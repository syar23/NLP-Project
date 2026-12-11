import json

import boto3
import pytest
from moto import mock_aws

from sareview.sources.aws import AwsSource, classify_policy_document

ADMIN_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
IAM_STAR_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["iam:*"], "Resource": "*"}]}
S3_READ_DOC = {"Version": "2012-10-17",
               "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}


@pytest.fixture(autouse=True)
def aws_env(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": "us-east-1", "MOTO_IAM_LOAD_MANAGED_POLICIES": "true"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


def test_classify_policy_document():
    assert classify_policy_document(ADMIN_DOC) == ["wildcard-admin"]
    assert classify_policy_document(IAM_STAR_DOC) == ["wildcard-iam"]
    assert classify_policy_document(S3_READ_DOC) == []
    deny = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
    assert classify_policy_document(deny) == []
    # URL-encoded string form, as some IAM APIs return it
    from urllib.parse import quote
    assert classify_policy_document(quote(json.dumps(ADMIN_DOC))) == ["wildcard-admin"]


def _setup_account(iam):
    # Programmatic-only service user with an admin managed policy and two keys.
    iam.create_user(UserName="ci-deployer", Tags=[{"Key": "Owner", "Value": "platform-team"},
                                                  {"Key": "Description", "Value": "CI deploys"}])
    iam.create_access_key(UserName="ci-deployer")
    iam.create_access_key(UserName="ci-deployer")
    iam.attach_user_policy(UserName="ci-deployer", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")

    # Service user whose privilege comes via a group with a wildcard customer policy.
    arn = iam.create_policy(PolicyName="everything", PolicyDocument=json.dumps(ADMIN_DOC))["Policy"]["Arn"]
    iam.create_group(GroupName="ops")
    iam.attach_group_policy(GroupName="ops", PolicyArn=arn)
    iam.create_user(UserName="backup-bot")
    iam.add_user_to_group(UserName="backup-bot", GroupName="ops")
    iam.create_access_key(UserName="backup-bot")
    iam.put_user_policy(UserName="backup-bot", PolicyName="iam-star", PolicyDocument=json.dumps(IAM_STAR_DOC))

    # Human: console password -> not a service account by the programmatic_only heuristic.
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="S3cure!Passw0rd")
    iam.create_access_key(UserName="alice")

    # Tagged service account that (wrongly) also has a console password.
    iam.create_user(UserName="legacy-svc", Tags=[{"Key": "AccountType", "Value": "service"}])
    iam.create_login_profile(UserName="legacy-svc", Password="S3cure!Passw0rd")

    # Under the service path, no keys yet.
    iam.create_user(UserName="etl", Path="/service/")

    # Roles: a normal one and a service-linked one that must be skipped.
    trust = json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                                       "Action": "sts:AssumeRole"}]})
    iam.create_role(RoleName="app-role", AssumeRolePolicyDocument=trust, Description="app runtime",
                    Tags=[{"Key": "Owner", "Value": "app-team"}])
    iam.put_role_policy(RoleName="app-role", PolicyName="read", PolicyDocument=json.dumps(S3_READ_DOC))
    iam.create_role(RoleName="AWSServiceRoleForX", Path="/aws-service-role/x.amazonaws.com/",
                    AssumeRolePolicyDocument=trust)


@mock_aws
def test_collects_service_users_with_default_heuristic():
    _setup_account(boto3.client("iam"))
    accounts = {a.name: a for a in AwsSource("aws-test", {}).collect()}

    assert set(accounts) == {"ci-deployer", "backup-bot"}
    ci = accounts["ci-deployer"]
    assert ci.key.startswith("aws-test:") and ci.key.endswith(":user/ci-deployer")
    assert ci.owner == "platform-team" and ci.description == "CI deploys"
    assert len(ci.active_credentials) == 2
    assert "managed:AdministratorAccess" in ci.permissions
    assert ci.tags["aws_kind"] == "user"

    bb = accounts["backup-bot"]
    assert "wildcard-admin:managed:everything (via group ops)" in bb.permissions
    assert "wildcard-iam:inline:iam-star" in bb.permissions


@mock_aws
def test_identify_by_tag_and_path_and_roles():
    _setup_account(boto3.client("iam"))
    src = AwsSource("aws-test", {
        "identify": {"tag": {"key": "AccountType", "value": "service"}, "path_prefix": "/service/"},
        "include_roles": True,
    })
    accounts = {a.name: a for a in src.collect()}

    assert set(accounts) == {"legacy-svc", "etl", "app-role"}
    assert "console-access" in accounts["legacy-svc"].permissions
    role = accounts["app-role"]
    assert role.key.endswith(":role/app-role")
    assert role.owner == "app-team" and role.description == "app runtime"
    assert role.permissions == ["inline:read"]
    assert role.credentials == []


@mock_aws
def test_organization_collects_each_member_account():
    org = boto3.client("organizations")
    org.create_organization(FeatureSet="ALL")
    member = org.create_account(AccountName="prod", Email="prod@example.com")["CreateAccountStatus"]["AccountId"]

    # Management account has one service user.
    mgmt_iam = boto3.client("iam")
    mgmt_iam.create_user(UserName="mgmt-bot")
    mgmt_iam.create_access_key(UserName="mgmt-bot")

    # Member account: create the review role and a service user inside it.
    creds = boto3.client("sts").assume_role(
        RoleArn=f"arn:aws:iam::{member}:role/OrganizationAccountAccessRole", RoleSessionName="setup")["Credentials"]
    member_iam = boto3.client("iam", aws_access_key_id=creds["AccessKeyId"],
                              aws_secret_access_key=creds["SecretAccessKey"], aws_session_token=creds["SessionToken"])
    member_iam.create_user(UserName="prod-bot")
    member_iam.create_access_key(UserName="prod-bot")

    src = AwsSource("org", {"org_role_name": "OrganizationAccountAccessRole"})
    keys = {a.key for a in src.collect()}
    assert f"org:{member}:user/prod-bot" in keys
    assert any(k.endswith(":user/mgmt-bot") for k in keys)
    assert src.errors == {}
