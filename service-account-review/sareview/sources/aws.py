"""AWS IAM source.

"Service accounts" in AWS are usually IAM users that exist only for
programmatic access (access keys, no console password). This source
collects them, optionally together with IAM roles, from a single AWS account
or from every account in an AWS Organization.

Options (all optional):

  profile          AWS CLI profile to start from
  region           region for STS/IAM clients (IAM is global; default us-east-1)
  assume_role_arn  role to assume before collecting (cross-account review)
  external_id      ExternalId for that assume-role call
  org_role_name    if set, list every ACTIVE account in the Organization and
                   assume arn:aws:iam::<account>:role/<org_role_name> in each.
                   Run from the management or a delegated-admin account.
  owner_tag        tag key holding the owner (default "Owner")
  description_tag  tag key holding the purpose (default "Description")
  identify         which IAM users count as service accounts. A user matches
                   if ANY configured criterion matches:
                     tag: {key: AccountType, value: service}
                     path_prefix: /service/
                     programmatic_only: true   # has access keys, no console password
                   Default: {programmatic_only: true}
  include_roles    also review IAM roles (default false). Service-linked
                   (/aws-service-role/) and IAM Identity Center
                   (/aws-reserved/) roles are always skipped.
  role_path_prefix only review roles under this path (default "/")
"""
from __future__ import annotations

import fnmatch
import json
import logging
from typing import Any, Iterable
from urllib.parse import unquote

from ..models import Credential, ServiceAccount, parse_dt
from .base import Source, register

log = logging.getLogger(__name__)

AWS_MANAGED_PREFIX = "arn:aws:iam::aws:policy/"
SKIPPED_ROLE_PATHS = ("/aws-service-role/", "/aws-reserved/")


def _paginate(client, op: str, key: str, **kwargs) -> Iterable[Any]:
    for page in client.get_paginator(op).paginate(**kwargs):
        yield from page.get(key, [])


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def classify_policy_document(doc: Any) -> list[str]:
    """Return risk markers for a policy document.

    ``wildcard-admin``  Allow * on *  (full administrator)
    ``wildcard-iam``    Allow iam:* on *  (can grant itself anything)
    """
    if isinstance(doc, str):
        doc = json.loads(unquote(doc))
    markers: set[str] = set()
    for stmt in _as_list((doc or {}).get("Statement")):
        if stmt.get("Effect") != "Allow" or "NotAction" in stmt:
            continue
        actions = [a.lower() for a in _as_list(stmt.get("Action"))]
        resources = _as_list(stmt.get("Resource"))
        if "*" not in resources:
            continue
        if "*" in actions:
            markers.add("wildcard-admin")
        elif "iam:*" in actions:
            markers.add("wildcard-iam")
    return sorted(markers)


@register("aws")
class AwsSource(Source):
    def collect(self) -> list[ServiceAccount]:
        import boto3  # imported here so boto3 is only needed for AWS sources
        from botocore.config import Config

        self._boto_config = Config(retries={"mode": "adaptive", "max_attempts": 10})
        base = boto3.Session(profile_name=self.options.get("profile"),
                             region_name=self.options.get("region", "us-east-1"))
        if self.options.get("assume_role_arn"):
            base = self._assume(base, self.options["assume_role_arn"], self.options.get("external_id"))

        role_name = self.options.get("org_role_name")
        if not role_name:
            return self._collect_account(base)

        accounts: list[ServiceAccount] = []
        org = base.client("organizations", config=self._boto_config)
        own_account = base.client("sts").get_caller_identity()["Account"]
        for acct in _paginate(org, "list_accounts", "Accounts"):
            if acct.get("Status") != "ACTIVE":
                continue
            acct_id = acct["Id"]
            try:
                session = base if acct_id == own_account else self._assume(
                    base, f"arn:aws:iam::{acct_id}:role/{role_name}", self.options.get("external_id"))
                accounts.extend(self._collect_account(session))
            except Exception as exc:  # keep reviewing the other accounts
                log.error("aws source %s: account %s skipped: %s", self.name, acct_id, exc)
                self.errors[acct_id] = str(exc)
        return accounts

    # ------------------------------------------------------------------ helpers

    def __init__(self, name: str, options: dict[str, Any]):
        super().__init__(name, options)
        self._policy_cache: dict[str, list[str]] = {}

    def _assume(self, session, role_arn: str, external_id: str | None):
        import boto3

        params = {"RoleArn": role_arn, "RoleSessionName": "service-account-review"}
        if external_id:
            params["ExternalId"] = external_id
        creds = session.client("sts").assume_role(**params)["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=session.region_name,
        )

    def _collect_account(self, session) -> list[ServiceAccount]:
        account_id = session.client("sts").get_caller_identity()["Account"]
        iam = session.client("iam", config=self._boto_config)
        self._policy_cache = {}  # policy ARNs are account-scoped for customer policies
        out: list[ServiceAccount] = []
        for user in _paginate(iam, "list_users", "Users"):
            sa = self._user_to_account(iam, account_id, user)
            if sa is not None:
                out.append(sa)
        if self.options.get("include_roles"):
            prefix = self.options.get("role_path_prefix", "/")
            for role in _paginate(iam, "list_roles", "Roles", PathPrefix=prefix):
                if role.get("Path", "/").startswith(SKIPPED_ROLE_PATHS):
                    continue
                out.append(self._role_to_account(iam, account_id, role))
        log.info("aws source %s: account %s -> %d service accounts", self.name, account_id, len(out))
        return out

    def _tags(self, iam, op: str, **kwargs) -> dict[str, str]:
        return {t["Key"]: t["Value"] for t in _paginate(iam, op, "Tags", **kwargs)}

    def _is_service_user(self, user: dict, tags: dict[str, str], has_keys: bool, has_password: bool) -> bool:
        identify = self.options.get("identify") or {"programmatic_only": True}
        tag_rule = identify.get("tag")
        if tag_rule and fnmatch.fnmatch(tags.get(tag_rule["key"], ""), str(tag_rule.get("value", "*"))) \
                and tag_rule["key"] in tags:
            return True
        prefix = identify.get("path_prefix")
        if prefix and user.get("Path", "/").startswith(prefix):
            return True
        if identify.get("programmatic_only") and has_keys and not has_password:
            return True
        return False

    def _user_to_account(self, iam, account_id: str, user: dict) -> ServiceAccount | None:
        username = user["UserName"]
        keys_meta = list(_paginate(iam, "list_access_keys", "AccessKeyMetadata", UserName=username))
        try:
            iam.get_login_profile(UserName=username)
            has_password = True
        except iam.exceptions.NoSuchEntityException:
            has_password = False
        tags = self._tags(iam, "list_user_tags", UserName=username)
        if not self._is_service_user(user, tags, bool(keys_meta), has_password):
            return None

        credentials = []
        for k in keys_meta:
            last = iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"]).get("AccessKeyLastUsed", {})
            credentials.append(Credential(
                id=k["AccessKeyId"],
                created_at=parse_dt(k.get("CreateDate")),
                last_used_at=parse_dt(last.get("LastUsedDate")),
                active=k.get("Status") == "Active",
            ))

        permissions = self._user_permissions(iam, username)
        if has_password:
            permissions.append("console-access")

        owner_tag = self.options.get("owner_tag", "Owner")
        desc_tag = self.options.get("description_tag", "Description")
        return ServiceAccount(
            id=f"{account_id}:user/{username}",
            name=username,
            source=self.name,
            owner=tags.get(owner_tag),
            description=tags.get(desc_tag),
            created_at=parse_dt(user.get("CreateDate")),
            last_used_at=parse_dt(user.get("PasswordLastUsed")),
            credentials=credentials,
            permissions=permissions,
            tags={**tags, "aws_account": account_id, "aws_arn": user["Arn"], "aws_kind": "user"},
        )

    def _role_to_account(self, iam, account_id: str, role: dict) -> ServiceAccount:
        name = role["RoleName"]
        detail = iam.get_role(RoleName=name)["Role"]  # list_roles omits RoleLastUsed
        tags = self._tags(iam, "list_role_tags", RoleName=name)
        perms: list[str] = []
        for p in _paginate(iam, "list_attached_role_policies", "AttachedPolicies", RoleName=name):
            perms += self._managed_policy_markers(iam, p)
        for pname in _paginate(iam, "list_role_policies", "PolicyNames", RoleName=name):
            doc = iam.get_role_policy(RoleName=name, PolicyName=pname)["PolicyDocument"]
            perms += self._inline_markers(pname, doc)
        return ServiceAccount(
            id=f"{account_id}:role/{name}",
            name=name,
            source=self.name,
            owner=tags.get(self.options.get("owner_tag", "Owner")),
            description=tags.get(self.options.get("description_tag", "Description")) or detail.get("Description"),
            created_at=parse_dt(detail.get("CreateDate")),
            last_used_at=parse_dt((detail.get("RoleLastUsed") or {}).get("LastUsedDate")),
            credentials=[],  # roles use short-lived STS credentials
            permissions=sorted(set(perms)),
            tags={**tags, "aws_account": account_id, "aws_arn": detail["Arn"], "aws_kind": "role"},
        )

    def _user_permissions(self, iam, username: str) -> list[str]:
        perms: list[str] = []
        for p in _paginate(iam, "list_attached_user_policies", "AttachedPolicies", UserName=username):
            perms += self._managed_policy_markers(iam, p)
        for pname in _paginate(iam, "list_user_policies", "PolicyNames", UserName=username):
            doc = iam.get_user_policy(UserName=username, PolicyName=pname)["PolicyDocument"]
            perms += self._inline_markers(pname, doc)
        for group in _paginate(iam, "list_groups_for_user", "Groups", UserName=username):
            g = group["GroupName"]
            for p in _paginate(iam, "list_attached_group_policies", "AttachedPolicies", GroupName=g):
                perms += [f"{m} (via group {g})" for m in self._managed_policy_markers(iam, p)]
            for pname in _paginate(iam, "list_group_policies", "PolicyNames", GroupName=g):
                doc = iam.get_group_policy(GroupName=g, PolicyName=pname)["PolicyDocument"]
                perms += [f"{m} (via group {g})" for m in self._inline_markers(pname, doc)]
        return sorted(set(perms))

    def _inline_markers(self, name: str, doc: Any) -> list[str]:
        return [f"inline:{name}"] + [f"{m}:inline:{name}" for m in classify_policy_document(doc)]

    def _managed_policy_markers(self, iam, attached: dict) -> list[str]:
        arn, name = attached["PolicyArn"], attached["PolicyName"]
        if arn not in self._policy_cache:
            markers = [f"managed:{name}"]
            if not arn.startswith(AWS_MANAGED_PREFIX):
                # Customer-managed: inspect the default version for wildcards.
                try:
                    version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
                    doc = iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"]["Document"]
                    markers += [f"{m}:managed:{name}" for m in classify_policy_document(doc)]
                except Exception as exc:  # missing iam:GetPolicyVersion etc.
                    log.warning("could not read policy %s: %s", arn, exc)
            self._policy_cache[arn] = markers
        return self._policy_cache[arn]
