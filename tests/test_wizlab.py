#!/usr/bin/env python3
# Stdlib-only harness (no external deps, matching wizlab). Locks the load-bearing invariants so
# refactors are safe without re-playing a lab: the 0/1/2/3 exit-code contract, IAM-trust parsing
# breadth, flag edges, and the main() dispatch guard. Run: python tests/test_wizlab.py
# What a new test may be, and where it goes: te-labkit-v2/CLAUDE.md §Tests. Contracts are tables
# (`InspectContract.ROWS`, the grading tables), driven through `exit_code` and `FakeWiz`.
import base64
import contextlib
import io
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import types
import typing
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import wizlab as wz

_MODULES = (*wz.MODULES, wz.idp, wz.idp.okta)


def _owner(name):
    """The module that defines `name`. Code inside the package addresses another module's name as
    `module.name`, so patching the owner reaches every caller; patching the package would reach none.
    Each name is defined in exactly one module and never imported by name into another."""
    return next(m for m in _MODULES if name in vars(m))

def _proc(returncode=0, stdout="", stderr=""):
    return types.SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def _trust(delegator, external_id, op="StringEquals", key="sts:ExternalId", action="sts:AssumeRole"):
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": delegator},
            "Action": action,
            "Condition": {op: {key: external_id}},
        }],
    }


class _Ended:
    code = None


@contextlib.contextmanager
def exits():
    """The suite's one statement of how a handler ends: `.code` is what main() would exit with. A
    WizlabError is reported the way main() reports it, a learner-state sys.exit passes its code through,
    and a plain return is 0."""
    ended = _Ended()
    try:
        yield ended
    except wz.WizlabError as e:
        ended.code = wz._fail(e)
    except SystemExit as e:
        ended.code = e.code
    else:
        ended.code = 0


def _jwt(**claims):
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"h.{body}.s"


class FakeWiz:
    """A tenant behind _post: mints a token for AUTH_URL and answers GraphQL by the top-level field of
    the document, so a test names the server object that answers, not a substring of our own document.
    `fields` values: a dict is that field's payload, a callable takes the variables and returns it, a
    `FakeWiz.error(msg)` is a GraphQL error. Unlisted fields answer {}. `calls` holds (field, variables)
    per request and `docs` the raw documents, so a test can assert what left the process."""
    ENV: typing.ClassVar = {"WIZ_CLIENT_ID": "cid", "WIZ_CLIENT_SECRET": "sec"}
    _FIELD = re.compile(r"^\s*(?:query|mutation)\b[^{]*\{\s*(\w+)|^\s*\{\s*(\w+)")
    _STR_OR_COMMENT = re.compile(r'"""(?:\\.|(?!""")[\s\S])*"""|"(?:\\.|[^"\\])*"|#[^\n]*')
    _VAR_DECL = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)\s*:")

    class error:
        """A GraphQL error; `beside` is the partial payload Wiz sends with it when a page truncates."""
        def __init__(self, message, beside=None):
            self.message, self.beside = message, beside

    def __init__(self, tid="tid", **fields):
        self.tid, self.fields, self.calls, self.docs, self.mints = tid, fields, [], [], 0

    @classmethod
    def _check_doc(cls, query, variables):
        cleaned = cls._STR_OR_COMMENT.sub(" ", query)
        stack, pairs, has_brace = [], {"}": "{", ")": "("}, False
        for ch in cleaned:
            if ch in ("{", "("):
                has_brace = has_brace or ch == "{"
                stack.append(ch)
            elif ch in pairs:
                if not stack or stack.pop() != pairs[ch]:
                    raise AssertionError(f"unbalanced {ch!r} in GraphQL document: {query!r}")
        if stack or not has_brace:
            raise AssertionError(f"unclosed {stack!r} in GraphQL document: {query!r}")
        declared = set(cls._VAR_DECL.findall(cleaned.split("{", 1)[0]))
        undeclared = set(variables) - declared
        if undeclared:
            raise AssertionError(f"undeclared GraphQL variable(s) {sorted(undeclared)} in {query!r}")
        return cleaned

    def __call__(self, url, data, headers, attempts=3, **_kw):
        if url == wz.auth_url() or url.endswith("/protocol/openid-connect/token"):
            self.mints += 1
            return {"access_token": _jwt(dc="dc", tid=self.tid, exp=int(wz.time.time()) + 3600)}
        variables = data.get("variables") or {}
        cleaned = self._check_doc(data["query"], variables)
        m = self._FIELD.match(cleaned)
        if not m:
            raise AssertionError(f"unrecognised GraphQL operation: {data['query']!r}")
        field = m.group(1) or m.group(2)
        self.calls.append((field, variables))
        self.docs.append(data["query"])
        answer = self.fields.get(field, {})
        if callable(answer):
            answer = answer(variables)
        if isinstance(answer, FakeWiz.error):
            return {"errors": [{"message": answer.message}],
                    "data": None if answer.beside is None else {field: answer.beside}}
        return {"data": {field: answer}}

    def sent(self, field):
        return [v for f, v in self.calls if f == field]


class FakeOkta:
    """An Okta Workflows Router behind _okta_call. `users` are logins or {login, okta_user_id} records.
    `fail` makes every call raise a WizlabError(3). `calls` holds each request body."""
    SEAM = "_okta_call"
    DOMAIN = "x.io"
    ENV: typing.ClassVar = {
        "OKTA_WF_INVOKE_URL": "https://okta.wf/invoke",
        "OKTA_WF_CLIENT_TOKEN": "tok123",
    }

    def __init__(self, users=(), fail=None):
        self.users = [
            {"login": u, "okta_user_id": f"oid-{i}"} if isinstance(u, str) else dict(u)
            for i, u in enumerate(users, 1)
        ]
        self.fail, self.calls = fail, []

    @property
    def logins(self):
        return [u["login"] for u in self.users]

    def __call__(self, invoke_url, token, body):
        self.calls.append(dict(body))
        if self.fail:
            raise wz.WizlabError(3, "Okta Workflows transport failure: boom")
        action = body.get("action")
        login = body.get("login")
        if action == "create":
            uid = f"oid-{len(self.users) + 1}"
            self.users.append({"login": login, "okta_user_id": uid})
            return {"login": f"{login}@{self.DOMAIN}", "okta_user_id": uid, "wiz_login_url": "https://wiz.io/login",
                    "expires_at": "2099-01-01"}
        if action == "inspect":
            u = next((u for u in self.users if u["login"] == login), None)
            return {"okta_user_id": u["okta_user_id"]} if u else {}
        return {}


def parsed(fn, argv):
    """`argv` as the handler receives it from main(): its verb's parsed flags. A callable that is not a
    verb (a stand-in) gets the list itself."""
    verb = next((v for v, f in wz.VERBS.items() if f is fn), None)
    return wz.parse(verb, list(argv)) if verb else list(argv)


def call(fn, argv):
    return fn(parsed(fn, argv))


def exit_code(fn, argv=(), *, wiz=None, env=None, out=None, err=None, **patches):
    """Drive one handler as main() would and return its exit code: flags parsed, then the call. Output
    is captured into `out`/`err` or dropped. `env` replaces the environment. `patches` name wz
    attributes: a Mock replaces the attribute, another callable is its side_effect, anything else its
    return_value. `wiz` is a FakeWiz behind _post, with the credentials token_and_dc reads."""
    wz._TOKENS.clear()
    wz._TOKEN.clear()
    with contextlib.ExitStack() as st:
        if wiz is not None:
            env = {**(os.environ if env is None else env), **FakeWiz.ENV}
            st.enter_context(mock.patch.object(_owner("_post"), "_post", wiz))
        if env is not None:
            st.enter_context(mock.patch.dict(wz.os.environ, env, clear=True))
        for name, value in patches.items():
            if isinstance(value, mock.Mock):
                st.enter_context(mock.patch.object(_owner(name), name, value))
            elif callable(value):
                st.enter_context(mock.patch.object(_owner(name), name, side_effect=value))
            else:
                st.enter_context(mock.patch.object(_owner(name), name, return_value=value))
        st.enter_context(contextlib.redirect_stdout(io.StringIO() if out is None else out))
        st.enter_context(contextlib.redirect_stderr(io.StringIO() if err is None else err))
        with exits() as ended:
            call(fn, argv)
    return ended.code


def _conn(*nodes):
    return {"nodes": list(nodes), "totalCount": len(nodes)}


@contextlib.contextmanager
def fake_api(side):
    """`side(query, variables) -> (data, tid)` behind both hops a lookup takes: api() for one document,
    _api_full() under the pager. One mock records every call, so a test can assert which left."""
    m = mock.MagicMock(side_effect=side)
    with mock.patch.object(_owner("api"), "api", m), \
         mock.patch.object(_owner("_api_full"), "_api_full", side_effect=lambda q, v, attempts=3: (*m(q, v), [])):
        yield m


class InspectContract(unittest.TestCase):
    """What every `<noun> inspect` verb keeps: present → 0, absent → 1, a --require it does not grade → 2,
    a tenant error → 3, a malformed invocation → 2. One row per noun; a noun shipped without a row fails
    `test_every_inspect_verb_has_a_row`. Which enum satisfies which --require is the noun's own class."""

    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "x"}
    SENSOR: typing.ClassVar = {"id": "s1", "name": "lab-x", "status": "ACTIVE", "type": "LINUX_VIRTUAL_MACHINE"}
    WORKFLOW: typing.ClassVar = {"id": "w1", "name": "lab-x-night-watch", "enabled": True, "project": {"name": "p"},
                                 "steps": [{"id": "s1", "name": "Route", "type": "SWITCH_CASE"}]}
    RUN: typing.ClassVar = {"id": "r1", "status": "COMPLETED",
                            "steps": [{"status": "COMPLETED", "outboundEdge": "x",
                                       "step": {"name": "Route", "type": "SWITCH_CASE"}}]}
    DEPLOYMENT: typing.ClassVar = {"id": "dep1", "name": "lab-x-cli", "type": "WIZ_CLI"}
    API: typing.ClassVar = {"id": "sa2", "name": "lab-x-api", "clientId": "cid", "clientSecret": "sec"}
    MCP: typing.ClassVar = {"id": "int1", "name": "lab-x-mcp", "status": "INITIALIZING"}
    SCAN: typing.ClassVar = {"id": "c1", "status": {"state": "DONE", "verdict": "FAILED_BY_POLICY"}}
    POLICY: typing.ClassVar = {"id": "pol-1", "name": "block-root"}
    OUTPOST: typing.ClassVar = {"id": "o1", "name": "lab-x", "status": "CONNECTED"}
    CONNECTOR: typing.ClassVar = {"id": "c1", "name": "lab-x-connector", "enabled": True, "status": "CONNECTED",
                                  "type": {"id": "aws"},
                                  "config": {"customerRoleARN": "arn:aws:iam::111111111111:role/WizAccess-Role"}}
    CLUSTER_ARN: typing.ClassVar = "arn:aws:eks:us-east-1:111111111111:cluster/lab-x"
    K8S: typing.ClassVar = {"id": "k1", "name": "lab-x-k8s", "enabled": True, "status": "CONNECTED",
                            "type": {"id": "eks"}}
    USER: typing.ClassVar = {"id": "u1", "email": "lab-x@wizlabs.cloudseclabs.io", "status": "ACTIVE",
                             "identityProviderTypeV2": "SAML"}
    SLOT_REPO: typing.ClassVar = "wiz-training/te-code-juice-shop-101-03"
    CORR: typing.ClassVar = {"id": "corr1", "ignored": False, "correlationRule": {"name": "Docker Correlation"},
                             "from": {"type": "DOCKERFILE", "name": "Dockerfile",
                                      "properties": {"externalId": f"github.com##{SLOT_REPO}##main##Dockerfile"}},
                             "to": {"type": "CONTAINER_IMAGE", "name": f"ghcr.io/{SLOT_REPO}:lab"}}
    PR_SCAN: typing.ClassVar = {"timestamp": "2026-10-18T18:00:03Z", "externalId": "conn##github.com##x/y##abc",
                                "extraDetails": {"status": {"state": "SUCCESS", "verdict": "PASSED_BY_POLICY"},
                                                 "totalMatches": 0,
                                                 "codeAnalyzerDetails": {"pullRequest": {"id": "7"}}}}
    PR_SCAN_OTHER: typing.ClassVar = {**PR_SCAN, "extraDetails": {**PR_SCAN["extraDetails"],
                                                                   "codeAnalyzerDetails": {"pullRequest": {"id": "8"}}}}
    PR_SCAN_PENDING: typing.ClassVar = {**PR_SCAN, "extraDetails": {**PR_SCAN["extraDetails"],
                                                                     "status": {"state": "PENDING", "verdict": None}}}
    ROWS: typing.ClassVar = {
        # The PR scan is a CI_CD_SCAN cloud event matched client-side on pullRequest.id; another PR's row,
        # a PENDING one and an empty page are absent.
        ("pullrequest", "inspect"): {
            "argv": ["--repo", SLOT_REPO, "--number", "7"],
            "present": {"cloudEvents": _conn(PR_SCAN)},
            "absent": [{"cloudEvents": _conn()}, {"cloudEvents": _conn(PR_SCAN_OTHER)},
                       {"cloudEvents": _conn(PR_SCAN_PENDING)}],
            "invalid": [["--repo", SLOT_REPO, "--number", "seven"]]},
        # The edge is read on the image side and matched on the Dockerfile's externalId prefix: a sibling
        # slot's edge is absent, and so is the same edge under another rule.
        ("correlation", "inspect"): {
            "argv": ["--repo", SLOT_REPO],
            "present": {"graphEntityCorrelations": _conn(CORR)},
            "absent": [{"graphEntityCorrelations": _conn()},
                       {"graphEntityCorrelations": _conn({**CORR, "from": {"properties": {
                           "externalId": "github.com##wiz-training/te-code-juice-shop-101-02##main##Dockerfile"}}})},
                       {"graphEntityCorrelations": _conn(
                           {**CORR, "correlationRule": {"name": "Container Image Annotation"}})}],
            "invalid": [[], ["--repo", "no slash"],
                        ["--repo", SLOT_REPO, "--since", "2026-10-27T11:17:00Z", "--since-boot"],
                        ["--repo", SLOT_REPO, "--since", "not-a-timestamp"]]},
        ("connector", "inspect"): {"argv": ["--account-id", "111111111111"],
                                   "present": {"connectors": _conn(CONNECTOR)}, "absent": [{"connectors": _conn()}]},
        # --cluster-arn keeps the row on the Wiz plane; the --cluster path is K8sConnectorGrading's.
        ("k8sconnector", "inspect"): {"argv": ["--cluster-arn", CLUSTER_ARN],
                                      "present": {"connectors": _conn(K8S)}, "absent": [{"connectors": _conn()}]},
        ("instance", "inspect"): {"argv": ["--account-id", "111111111111", "--type", "VIRTUAL_MACHINE"],
                                  "present": {"cloudResources": {"totalCount": 1}},
                                  "absent": [{"cloudResources": {"totalCount": 0}}]},
        ("container", "inspect"): {"argv": ["--account-id", "111111111111", "--image-contains", "lab-x",
                                            "--require-image"],
                                   "present": {"graphSearch": {"totalCount": 1}},
                                   "absent": [{"graphSearch": {"totalCount": 0}}],
                                   "invalid": [["--image-contains", "lab-x"]]},
        ("sensor", "inspect"): {"argv": ["--name", "lab-x"],
                                "present": {"sensors": _conn(SENSOR)}, "absent": [{"sensors": _conn()}]},
        ("serviceaccount", "inspect"): {"argv": ["--name", "lab-x-cli"],
                                        "present": {"deployments": _conn(DEPLOYMENT)},
                                        "absent": [{"deployments": _conn()}]},
        ("apiaccount", "inspect"): {"argv": ["--name", "lab-x-api"],
                                    "present": {"serviceAccounts": _conn(API)},
                                    "absent": [{"serviceAccounts": _conn()}]},
        # INITIALIZING satisfies `exists`: that is what createIntegration returns, and ACTIVE only
        # follows first use — `--require active` on a healthy fresh integration is MCPGrading's row.
        ("mcp", "inspect"): {"argv": ["--name", "lab-x-mcp"],
                             "present": {"integrations": _conn(MCP)}, "absent": [{"integrations": _conn()}]},
        ("code-scan", "inspect"): {"argv": ["--timeout", "0", "--require", "published"],
                                   "present": {"cicdScans": _conn(SCAN)}, "absent": [{"cicdScans": _conn()}],
                                   "invalid": [["--tag-value", "bad value!"]]},
        ("policy", "inspect"): {"argv": ["--name", "block-root"],
                                "present": {"cicdScanPolicies": _conn(POLICY)},
                                "absent": [{"cicdScanPolicies": _conn()}], "invalid": [[]]},
        # The absent sensor with detections present is the scoping case: an unscoped count would grade 0.
        ("detection", "inspect"): {"argv": ["--name", "lab-x", "--rule-name", "R"],
                                   "present": {"sensors": _conn(SENSOR), "detections": {"totalCount": 3}},
                                   "absent": [{"sensors": _conn(SENSOR), "detections": {"totalCount": 0}},
                                              {"sensors": _conn(), "detections": {"totalCount": 3}}],
                                   "invalid": [["--name", "lab-x"]]},
        ("workflow", "inspect"): {"argv": ["--name", "lab-x"],
                                  "present": {"automationWorkflows": _conn(WORKFLOW)},
                                  "absent": [{"automationWorkflows": _conn()}]},
        ("workflow-run", "inspect"): {"argv": ["--name", "lab-x"],
                                      "present": {"automationWorkflows": _conn(WORKFLOW),
                                                  "automationWorkflowRuns": _conn(RUN)},
                                      "absent": [{"automationWorkflows": _conn(WORKFLOW),
                                                  "automationWorkflowRuns": _conn()},
                                                 {"automationWorkflows": _conn()}],
                                      "invalid": [["--name", "lab-x", "--require", "branch"]]},
        ("outpost", "inspect"): {"argv": ["--name", "lab-x"],
                                 "present": {"outposts": _conn(OUTPOST)}, "absent": [{"outposts": _conn()}]},
        # `--wiz` reads the tenant's own record; without it the verb reads Okta (OktaContract). deleteUser
        # is a soft delete, so a DELETED record is absent.
        ("user", "inspect"): {"argv": ["--wiz"],
                              "present": {"users": _conn(USER)},
                              "absent": [{"users": _conn()}, {"users": _conn(dict(USER, status="DELETED"))}]},
    }
    # Graded off another system, in its own class.
    NOT_WIZ: typing.ClassVar = {("role", "inspect"): "CSP CLIs"}

    def _code(self, verb, argv, fields):
        with mock.patch.object(wz.time, "sleep", lambda *_: None):
            return exit_code(wz.VERBS[verb], argv, wiz=FakeWiz(**fields), env=self.ENV)

    def test_every_inspect_verb_has_a_row(self):
        self.assertEqual({v for v in wz.VERBS if v[1] == "inspect"}, set(self.ROWS) | set(self.NOT_WIZ))

    def test_present_is_0_and_absent_is_1(self):
        for verb, row in self.ROWS.items():
            with self.subTest(verb=verb):
                self.assertEqual(self._code(verb, row["argv"], row["present"]), 0)
                for absent in row["absent"]:
                    self.assertEqual(self._code(verb, row["argv"], absent), 1, absent)

    def test_a_tenant_error_is_environment_3_never_learner_1(self):
        for verb, row in self.ROWS.items():
            with self.subTest(verb=verb):
                field = next(iter(row["present"]))
                self.assertEqual(self._code(verb, row["argv"], {field: FakeWiz.error("denied")}), 3)

    def test_a_require_the_verb_does_not_grade_is_2(self):
        for verb, row in self.ROWS.items():
            if "--require" in wz.FLAGS[verb]:
                with self.subTest(verb=verb):
                    self.assertEqual(self._code(verb, [*row["argv"], "--require", "bogus"], row["present"]), 2)

    def test_a_malformed_invocation_is_2(self):
        for verb, row in self.ROWS.items():
            for argv in row.get("invalid", []):
                with self.subTest(verb=verb, argv=argv):
                    self.assertEqual(self._code(verb, argv, row["present"]), 2)


def _mutations(wiz):
    return [f for f, _ in wiz.calls if f.startswith(("create", "update", "delete", "uninstall", "run"))]


class EnsureContract(unittest.TestCase):
    """SPEC.md §What `ensure` promises, one row per noun: absent → created (exit 0); present and matching →
    exit 0 with the row's own mutations (none, or delete-and-re-mint for a credential); a tenant error → 3
    with nothing mutated; a missing required flag → 2. What counts as drift is the noun's own class."""

    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "x"}
    CONNECTOR: typing.ClassVar = dict(InspectContract.CONNECTOR)
    SA: typing.ClassVar = {"id": "sa1", "name": "lab-x-sensor", "clientId": "cid", "clientSecret": "sec"}
    CLI: typing.ClassVar = {"clientSecret": "sec", "deployment": {
        "id": "dep2", "name": "lab-x-cli", "type": "WIZ_CLI", "object": {"serviceAccount": {"clientId": "cid"}}}}
    POLICY: typing.ClassVar = {"id": "pol-1", "name": "block-root", "params": {
        "severityThreshold": "HIGH", "countThreshold": 1, "cloudConfigurationRules": [{"id": "ctl-1"}]}}
    CTL: typing.ClassVar = {"id": "ctl-1", "name": "Last User Is 'root'", "severity": "HIGH"}
    MCP: typing.ClassVar = {"integration": {
        "id": "int1", "name": "lab-x-mcp", "status": "INITIALIZING",
        "serviceAccount": {"clientId": "cid", "clientSecret": "sec", "scopes": ["read:all"],
                           "type": "INTEGRATION"}}}
    OUTPOST: typing.ClassVar = {"id": "o1", "name": "lab-x", "status": "CONNECTED",
                                "allowedRegions": ["us-east-1"], "config": {"roleARN": "a"}}
    NOT_WIZ: typing.ClassVar = {("role", "ensure"): "CSP CLIs",
                                ("k8sconnector", "ensure"): "aws + kubectl mint the token, K8sConnectorGrading",
                                ("code-scan", "ensure"): "git + wizcli publish the scan, CodeScanGrading",
                                ("user", "ensure"): "Okta, OktaContract"}

    @classmethod
    def setUpClass(cls):
        cls.definition = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)  # noqa: SIM115
        json.dump({"steps": [], "triggers": []}, cls.definition)
        cls.definition.close()

    @classmethod
    def tearDownClass(cls):
        os.unlink(cls.definition.name)

    def rows(self):
        wf = InspectContract.WORKFLOW
        return {
            ("connector", "ensure"): {
                "argv": ["--account-id", "111111111111"],
                "absent": {"connectors": _conn(), "createConnector": {"connector": self.CONNECTOR}},
                "present": {"connectors": _conn(self.CONNECTOR)},
                "creates": ["createConnector"], "invalid": [[]]},
            ("sensor", "ensure"): {
                "argv": ["--name", "lab-x-sensor"],
                "absent": {"serviceAccounts": _conn(), "createServiceAccount": {"serviceAccount": self.SA}},
                "present": {"serviceAccounts": _conn(self.SA), "createServiceAccount": {"serviceAccount": self.SA}},
                "creates": ["createServiceAccount"],
                "present_mutates": ["deleteServiceAccount", "createServiceAccount"]},
            ("serviceaccount", "ensure"): {
                "argv": ["--name", "lab-x-cli"],
                "absent": {"deployments": _conn(), "createCliDeployment": self.CLI},
                "present": {"deployments": _conn(self.CLI["deployment"]), "createCliDeployment": self.CLI},
                "creates": ["createCliDeployment"], "present_mutates": ["deleteCliDeployment", "createCliDeployment"]},
            ("apiaccount", "ensure"): {
                "argv": ["--name", "lab-x-api"],
                "absent": {"serviceAccounts": _conn(),
                           "createServiceAccount": {"serviceAccount": InspectContract.API}},
                "present": {"serviceAccounts": _conn(InspectContract.API),
                            "createServiceAccount": {"serviceAccount": InspectContract.API}},
                "creates": ["createServiceAccount"],
                "present_mutates": ["deleteServiceAccount", "createServiceAccount"],
                "invalid": [["--name", "lab-x-api", "--scopes", "readall"]]},
            ("mcp", "ensure"): {
                "argv": ["--name", "lab-x-mcp"],
                "absent": {"integrations": _conn(), "createIntegration": self.MCP},
                "present": {"integrations": _conn(InspectContract.MCP), "createIntegration": self.MCP},
                "creates": ["createIntegration"],
                "present_mutates": ["deleteIntegration", "createIntegration"],
                "invalid": [["--name", "lab-x-mcp", "--scopes", "readall"]]},
            ("policy", "ensure"): {
                "argv": ["--name", "block-root"],
                "absent": {"cicdScanPolicies": _conn(), "cloudConfigurationRules": _conn(self.CTL),
                           "createCICDScanPolicy": {"scanPolicy": {"id": "pol-1", "name": "block-root"}}},
                "present": {"cicdScanPolicies": _conn(self.POLICY)},
                "creates": ["createCICDScanPolicy"], "invalid": [[]]},
            ("workflow", "ensure"): {
                "argv": ["--name", wf["name"], "--definition", self.definition.name],
                "absent": {"automationWorkflows": _conn(), "validateAutomationWorkflow": {"issues": []},
                           "createAutomationWorkflow": {"workflow": wf}},
                "present": {"automationWorkflows": _conn(wf), "validateAutomationWorkflow": {"issues": []},
                            "updateAutomationWorkflow": {"workflow": wf}},
                "creates": ["createAutomationWorkflow"], "present_mutates": ["updateAutomationWorkflow"],
                "invalid": [["--name", "lab-x"]]},
            ("workflow-run", "ensure"): {
                "argv": ["--name", wf["name"], "--initial-step", "Route", "--data", self.definition.name],
                "absent": {"automationWorkflows": _conn(wf),
                           "runAutomationWorkflowTest": {"workflowRun": InspectContract.RUN},
                           "automationWorkflowRuns": _conn(InspectContract.RUN)},
                "present": {"automationWorkflows": _conn(wf),
                            "runAutomationWorkflowTest": {"workflowRun": InspectContract.RUN},
                            "automationWorkflowRuns": _conn(InspectContract.RUN)},
                "creates": ["runAutomationWorkflowTest"], "present_mutates": ["runAutomationWorkflowTest"],
                "invalid": [["--name", "lab-x"], ["--name", "lab-x", "--initial-step", "Route"],
                            ["--name", "lab-x", "--data", self.definition.name]]},
            ("outpost", "ensure"): {
                "argv": ["--name", "lab-x", "--role-arn", "a"],
                "absent": {"outposts": _conn(), "createOutpost": {"outpost": self.OUTPOST}},
                "present": {"outposts": _conn(self.OUTPOST)},
                "creates": ["createOutpost"], "invalid": [["--name", "lab-x"]]},
        }

    def _run(self, verb, argv, fields):
        wiz = FakeWiz(**fields)
        return exit_code(wz.VERBS[verb], argv, wiz=wiz, env=self.ENV), wiz

    def test_every_ensure_verb_has_a_row(self):
        self.assertEqual({v for v in wz.VERBS if v[1] == "ensure"}, set(self.rows()) | set(self.NOT_WIZ))

    def test_absent_is_created_and_present_is_converged(self):
        for verb, row in self.rows().items():
            with self.subTest(verb=verb):
                code, wiz = self._run(verb, row["argv"], row["absent"])
                self.assertEqual((code, _mutations(wiz)), (0, row["creates"]))
                code, wiz = self._run(verb, row["argv"], row["present"])
                self.assertEqual((code, _mutations(wiz)), (0, row.get("present_mutates", [])))

    def test_connector_reauth_patches_authparams_unchanged(self):
        """A trust rotated after CONNECTED is invisible: status CONNECTED, errorCode null, no health issue,
        lastActivity frozen, and Rescan changes nothing (tracks/aws-connector-auth-break-201
        AUTH-ROTATE-SILENT-001, AUTH-RESCAN-NOOP-021). The one lever is a patch that re-submits the stored
        authParams, so --reauth must send updateConnector on a connector `ensure` would otherwise leave
        alone, with the customerRoleARN it already holds."""
        present = {"connectors": _conn(self.CONNECTOR),
                   "updateConnector": {"connector": dict(self.CONNECTOR, status="INITIAL_SCANNING")}}
        argv = ["--account-id", "111111111111", "--reauth"]
        code, wiz = self._run(("connector", "ensure"), argv, present)
        self.assertEqual((code, _mutations(wiz)), (0, ["updateConnector"]))
        self.assertEqual(wiz.sent("updateConnector")[0]["input"]["patch"],
                         {"authParams": {"customerRoleARN": self.CONNECTOR["config"]["customerRoleARN"]}})
        # gcp carries no authParams to re-submit; an outpost-bound connector's binding lives in authParams.
        code, wiz = self._run(("connector", "ensure"), ["--cloud", "gcp", *argv], present)
        self.assertEqual((code, _mutations(wiz)), (2, []))
        bound = {"connectors": _conn(dict(self.CONNECTOR, outpost={"id": "o1", "name": "lab-x"}))}
        code, wiz = self._run(("connector", "ensure"), argv, bound)
        self.assertEqual((code, _mutations(wiz)), (2, []))
        # The drift repair is the same patch without --reauth, so it is refused the same way.
        drift = ["--account-id", "111111111111", "--role-arn", "arn:aws:iam::111111111111:role/other"]
        code, wiz = self._run(("connector", "ensure"), drift, bound)
        self.assertEqual((code, _mutations(wiz)), (2, []))

    def test_a_tenant_error_mutates_nothing_and_is_3(self):
        for verb, row in self.rows().items():
            with self.subTest(verb=verb):
                field = next(iter(row["absent"]))
                code, wiz = self._run(verb, row["argv"], {**row["absent"], field: FakeWiz.error("denied")})
                self.assertEqual((code, _mutations(wiz)), (3, []))

    def test_a_missing_required_flag_is_2_before_any_request(self):
        for verb, row in self.rows().items():
            for argv in row.get("invalid", []):
                with self.subTest(verb=verb, argv=argv):
                    code, wiz = self._run(verb, argv, row["absent"])
                    self.assertEqual((code, wiz.calls), (2, []))


class DeleteContract(unittest.TestCase):
    """Every `<noun> delete`: present → the delete mutation, exit 0; absent → exit 0 and no mutation;
    a tenant error → 3 and no mutation."""

    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "x"}
    USER: typing.ClassVar = {"id": "okta_lab-x@wizlabs.cloudseclabs.io", "email": "lab-x@wizlabs.cloudseclabs.io",
                             "status": "ACTIVE", "identityProviderTypeV2": "SSO"}
    ROWS: typing.ClassVar = {
        ("connector", "delete"): {"argv": ["--account-id", "111111111111"], "field": "connectors",
                                  "node": InspectContract.CONNECTOR, "deletes": ["deleteConnector"]},
        ("k8sconnector", "delete"): {"argv": ["--cluster-arn", InspectContract.CLUSTER_ARN], "field": "connectors",
                                     "node": InspectContract.K8S, "deletes": ["deleteConnector"]},
        ("sensor", "delete"): {"argv": ["--name", "lab-x-sensor"], "field": "serviceAccounts",
                               "node": EnsureContract.SA, "deletes": ["deleteServiceAccount"]},
        ("serviceaccount", "delete"): {"argv": ["--name", "lab-x-cli"], "field": "deployments",
                                       "node": EnsureContract.CLI["deployment"], "deletes": ["deleteCliDeployment"]},
        ("apiaccount", "delete"): {"argv": ["--name", "lab-x-api"], "field": "serviceAccounts",
                                   "node": InspectContract.API, "deletes": ["deleteServiceAccount"]},
        ("mcp", "delete"): {"argv": ["--name", "lab-x-mcp"], "field": "integrations",
                            "node": InspectContract.MCP, "deletes": ["deleteIntegration"]},
        ("policy", "delete"): {"argv": ["--name", "block-root"], "field": "cicdScanPolicies",
                               "node": EnsureContract.POLICY, "deletes": ["deleteCICDScanPolicy"]},
        ("outpost", "delete"): {"argv": ["--name", "lab-x"], "field": "outposts",
                                "node": dict(EnsureContract.OUTPOST, status="UNINSTALLED"),
                                "deletes": ["deleteOutpost"]},
        ("user", "delete"): {"argv": [], "field": "users", "node": USER, "deletes": ["deleteUser"]},
    }

    def _run(self, verb, argv, fields):
        wiz = FakeWiz(**fields)
        return exit_code(wz.VERBS[verb], argv, wiz=wiz, env=self.ENV), wiz

    def test_every_delete_verb_has_a_row(self):
        self.assertEqual({v for v in wz.VERBS if v[1] == "delete"}, set(self.ROWS))

    def test_present_is_deleted_absent_is_a_no_op_and_an_error_mutates_nothing(self):
        for verb, row in self.ROWS.items():
            with self.subTest(verb=verb):
                code, wiz = self._run(verb, row["argv"], {row["field"]: _conn(row["node"])})
                self.assertEqual((code, _mutations(wiz)), (0, row["deletes"]))
                code, wiz = self._run(verb, row["argv"], {row["field"]: _conn()})
                self.assertEqual((code, _mutations(wiz)), (0, []))
                code, wiz = self._run(verb, row["argv"], {row["field"]: FakeWiz.error("denied")})
                self.assertEqual((code, _mutations(wiz)), (3, []))


class FakeGitHub:
    """GitHub REST behind _gh_call for the code-lab verbs: the App's installation token, the pool's claim
    refs in te-code-labs, and slot repos' Dockerfile, branches and pull requests. `claims` is
    {slot: session stem}; `claim_ages` is {slot: seconds_old} (default 0); `fail` makes every call a
    transport failure (3). `calls` holds (method, path)."""
    LAB = "juice-shop-101"
    CONTROL = "/repos/wiz-training/te-code-labs"
    SLOT_PREFIX = "/repos/wiz-training/te-code-"
    REPO = "/repos/wiz-training/te-code-juice-shop-101-02"

    def __init__(self, slots=("01", "02"), claims=None, claim_ages=None,
                 dockerfile="FROM x\nUSER root\nENV LAB_SLOT=02\n", prs=(), branches=None, fail=False,
                 extra_repos=()):
        self.slots, self.claims, self.claim_ages = list(slots), dict(claims or {}), dict(claim_ages or {})
        self.extra_repos = list(extra_repos)
        self.claim_shas = {k: f"sha-{k}" for k in self.claims}
        self.dockerfile, self.prs, self.fail = dockerfile, [dict(p) for p in prs], fail
        self.calls, self.bodies, self.puts, self.commits = [], [], [], {}
        self.branches = dict(branches) if branches is not None else {"main": "mainsha"}

    def _ref_lab_slot(self, key):
        return key.split("/", 1) if "/" in key else (self.LAB, key)

    def __call__(self, method, path, body=None, token=None):
        self.calls.append((method, path))
        self.bodies.append(body)
        if self.fail:
            raise wz.WizlabError(3, "GitHub transport failure: boom")
        if path.startswith("/app/installations/") and method == "POST":
            return 201, {"token": "ghs_test"}
        if path.startswith("/orgs/wiz-training/repos"):
            all_repos = [{"name": f"te-code-{self.LAB}-{s}"} for s in self.slots] + [
                {"name": name} for name in self.extra_repos
            ]
            m_page = re.search(r"[?&]page=(\d+)", path)
            m_per = re.search(r"[?&]per_page=(\d+)", path)
            page = int(m_page.group(1)) if m_page else 1
            per_page = int(m_per.group(1)) if m_per else 100
            start = (page - 1) * per_page
            return 200, all_repos[start:start + per_page]
        if path == f"{self.CONTROL}/git/matching-refs/{wz.CLAIM_NS}/":
            return 200, [{"ref": f"refs/{wz.CLAIM_NS}/{self._ref_lab_slot(k)[0]}/slot-{self._ref_lab_slot(k)[1]}",
                          "object": {"sha": self.claim_shas.get(k, f"sha-{k}")}} for k in sorted(self.claims)]
        if path.startswith(f"{self.CONTROL}/git/matching-refs/{wz.CLAIM_NS}/{self.LAB}/"):
            return 200, [{"ref": f"refs/{wz.CLAIM_NS}/{self.LAB}/slot-{s}",
                          "object": {"sha": self.claim_shas.get(s, f"sha-{s}")}}
                         for s in sorted(self.claims) if "/" not in s]
        if path.startswith(f"{self.CONTROL}/git/commits/") and method == "GET":
            sha = path.rsplit("/git/commits/", 1)[-1]
            key = next((k for k, v in self.claim_shas.items() if v == sha), sha.removeprefix("sha-"))
            dt = wz.datetime.datetime.fromtimestamp(
                wz.time.time() - self.claim_ages.get(key, 0), wz.datetime.timezone.utc
            )
            ts = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            return 200, {"message": self.claims[key], "author": {"date": ts}, "committer": {"date": ts}}
        if path == f"{self.CONTROL}/git/commits" and method == "POST":
            sha = f"newsha-{len(self.commits) + 1}"
            self.commits["pending"] = body["message"]
            self.commits[sha] = {"message": body["message"], "parents": list(body.get("parents") or [])}
            return 201, {"sha": sha}
        if path == f"{self.CONTROL}/git/refs" and method == "POST":
            if not body["ref"].startswith(f"refs/{wz.CLAIM_NS}/"):
                raise AssertionError(f"unexpected claim ref {body['ref']!r}")
            slot = body["ref"].rsplit("slot-", 1)[-1]
            if slot in self.claims:
                return 422, {"message": "Reference already exists"}
            self.claims[slot] = (self.commits.get(body["sha"]) or {}).get("message", self.commits["pending"])
            self.claim_shas[slot] = body["sha"]
            self.claim_ages.pop(slot, None)
            return 201, {}
        if path.startswith(f"{self.CONTROL}/git/refs/{wz.CLAIM_NS}/") and method == "PATCH":
            lab, slot_ref = path.split(f"/git/refs/{wz.CLAIM_NS}/", 1)[1].split("/", 1)
            slot = slot_ref.rsplit("slot-", 1)[-1]
            key = slot if (lab == self.LAB and slot in self.claims) else f"{lab}/{slot}"
            cur_sha = self.claim_shas.get(key, f"sha-{key}")
            commit = self.commits.get(body["sha"]) or {}
            if key not in self.claims or body.get("force", False) or cur_sha not in commit.get("parents", ()):
                return 422, {"message": "Update is not a fast forward"}
            self.claims[key] = commit["message"]
            self.claim_shas[key] = body["sha"]
            self.claim_ages.pop(key, None)
            return 200, {"ref": f"refs/{wz.CLAIM_NS}/{lab}/slot-{slot}", "object": {"sha": body["sha"]}}
        if path.startswith(f"{self.CONTROL}/git/refs/{wz.CLAIM_NS}/") and method == "DELETE":
            lab, slot_ref = path.split(f"/git/refs/{wz.CLAIM_NS}/", 1)[1].split("/", 1)
            slot = slot_ref.rsplit("slot-", 1)[-1]
            key = slot if (lab == self.LAB and slot in self.claims) else f"{lab}/{slot}"
            self.claim_shas.pop(key, None)
            return (204, {}) if self.claims.pop(key, None) is not None else (422, {})
        if path.startswith(f"{self.REPO}/contents/Dockerfile") and method == "GET":
            return 200, {"content": base64.b64encode(self.dockerfile.encode()).decode(), "sha": "fsha"}
        if path == f"{self.REPO}/git/ref/heads/main":
            return 200, {"object": {"sha": "mainsha"}}
        if path == f"{self.REPO}/git/refs" and method == "POST":
            name = body["ref"].split("refs/heads/", 1)[-1]
            if name in self.branches:
                return 422, {"message": "Reference already exists"}
            self.branches[name] = body["sha"]
            return 201, {}
        if path.startswith(self.SLOT_PREFIX) and "/git/refs/heads/" in path and method == "PATCH":
            name = path.split("/git/refs/heads/", 1)[-1]
            if name not in self.branches or not body.get("force", False):
                return 422, {"message": "Update is not a fast forward"}
            self.branches[name] = body["sha"]
            return 200, {"ref": f"refs/heads/{name}", "object": {"sha": body["sha"]}}
        if path.startswith(self.SLOT_PREFIX) and "/git/refs/heads/" in path and method == "DELETE":
            name = path.split("/git/refs/heads/", 1)[-1]
            return (204, {}) if self.branches.pop(name, None) is not None else (422, {})
        if path.startswith(f"{self.REPO}/contents/Dockerfile") and method == "PUT":
            branch = body.get("branch", "main")
            want_sha = "fsha" if self.branches.get(branch) == self.branches.get("main", "mainsha") else "patched-fsha"
            if body.get("sha") != want_sha:
                return 409, {"message": "Dockerfile does not match"}
            self.puts.append(body)
            self.branches[branch] = f"putsha-{len(self.puts)}"
            return 200, {}
        if path.startswith(f"{self.REPO}/pulls") and method == "POST":
            self.prs.append({"number": 7, "state": "open", "head": {"ref": body["head"]}})
            return 201, {"number": 7}
        if path.startswith(self.SLOT_PREFIX) and "/pulls" in path and method == "GET":
            head = path.split("head=", 1)[-1].split("&")[0].split(":", 1)[-1]
            return 200, [p for p in self.prs if p.get("state", "open") == "open" and p["head"]["ref"] == head]
        if path.startswith(self.SLOT_PREFIX) and "/pulls/" in path and method == "PATCH":
            num = int(path.rsplit("/pulls/", 1)[-1])
            for p in self.prs:
                if p["number"] == num:
                    p["state"] = body["state"]
                    return 200, p
            return 404, {"message": "Not Found"}
        raise AssertionError(f"unrouted {method} {path}")


def _gh_app_env():
    """WIZ_LABS_GH_APP as the one JSON secret: the App id, installation id and a base64 PEM key, generated
    here so the RS256 signing path runs for real."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    secret = {"app_id": "123", "install_id": "456", "key": base64.b64encode(pem).decode()}
    return {"WIZ_LABS_GH_APP": json.dumps(secret)}


class CorrelationGrading(unittest.TestCase):
    """`correlation inspect --since / --since-boot`: Wiz updates a reused slot repo's correlation edge in
    place (`createdAt` stays fixed while `updatedAt` moves on image rebuild), and
    `GraphEntityCorrelationFilters` has no time filter, so the cut-off compares `updatedAt >= since`
    client-side."""

    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "x"}
    REPO = InspectContract.SLOT_REPO
    EDGE: typing.ClassVar = {**InspectContract.CORR, "createdAt": "2026-10-16T22:21:24Z",
                             "updatedAt": "2026-10-26T21:53:26Z"}

    def _code(self, argv, *edges, out=None):
        return exit_code(wz.cmd_correlation_inspect, ["--repo", self.REPO, *argv],
                         wiz=FakeWiz(graphEntityCorrelations=_conn(*edges)), env=self.ENV, out=out)

    def test_since_rejects_stale_updated_at_and_accepts_newer_or_equal(self):
        out = io.StringIO()
        self.assertEqual(self._code(["--since", "2026-10-27T11:17:00Z"], self.EDGE, out=out), 1)
        self.assertIn("2026-10-26T21:53:26Z", out.getvalue())
        self.assertEqual(self._code(["--since", "2026-10-26T21:53:26Z"], self.EDGE), 0)
        self.assertEqual(self._code(["--since", "2026-10-26T00:00:00Z"], self.EDGE), 0)
        self.assertEqual(self._code(["--since", "2026-10-26T00:00:00Z"], InspectContract.CORR), 1)
        self.assertEqual(self._code([], InspectContract.CORR), 0)

    def test_since_boot_reads_boot_at_and_exits_3_when_missing_and_2_on_conflict(self):
        with tempfile.TemporaryDirectory() as td:
            boot_at = pathlib.Path(td) / "boot_at"
            with mock.patch.object(_owner("BOOT_AT"), "BOOT_AT", boot_at):
                self.assertEqual(self._code(["--since-boot"], self.EDGE), 3)
                boot_at.write_text("2026-10-27T11:17:00Z\n")
                self.assertEqual(self._code(["--since-boot"], self.EDGE), 1)
                fresh = {**self.EDGE, "updatedAt": "2026-10-27T11:25:00Z"}
                self.assertEqual(self._code(["--since-boot"], fresh), 0)
                self.assertEqual(self._code(["--since", "2026-10-27T11:17:00Z", "--since-boot"], fresh), 2)


class PullRequestGrading(unittest.TestCase):
    """`pullrequest inspect --require passed`: a completed scan whose verdict is PASSED_BY_POLICY or
    WARN_BY_POLICY passes (the default vulnerabilities policy warns on every Juice Shop slot's npm tree,
    and the PR plane carries no Dockerfile finding); FAILED_BY_POLICY is 1; a scan that did not run,
    FAILURE or SKIPPED, is environment 3 under either --require. Two connectors covering one repo emit two
    rows for one PR; the newest wins."""

    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "x"}

    def _row(self, state, verdict, ts="2026-10-18T18:00:03Z", pr="7", matches=0):
        return {"timestamp": ts, "externalId": "c##github.com##x/y##abc",
                "extraDetails": {"status": {"state": state, "verdict": verdict}, "totalMatches": matches,
                                 "codeAnalyzerDetails": {"pullRequest": {"id": pr}}}}

    def _code(self, argv, *rows, out=None):
        return exit_code(wz.cmd_pullrequest_inspect, ["--repo", "x/y", "--number", "7", *argv],
                         wiz=FakeWiz(cloudEvents=_conn(*rows)), env=self.ENV, out=out)

    def test_passed_accepts_warn_and_rejects_failed(self):
        out = io.StringIO()
        warned = self._row("SUCCESS", "WARN_BY_POLICY", matches=10)
        self.assertEqual(self._code(["--require", "passed"], warned, out=out), 0)
        self.assertIn("PR_SCAN_VERDICT=WARN_BY_POLICY\n", out.getvalue())
        self.assertIn("PR_SCAN_FINDINGS=10\n", out.getvalue())
        self.assertEqual(self._code(["--require", "passed"], self._row("SUCCESS", "FAILED_BY_POLICY")), 1)
        self.assertEqual(self._code(["--require", "scanned"], self._row("SUCCESS", "FAILED_BY_POLICY")), 0)

    def test_a_scan_that_did_not_run_is_3(self):
        for state in ("FAILURE", "SKIPPED"):
            with self.subTest(state=state):
                self.assertEqual(self._code(["--require", "scanned"], self._row(state, None)), 3)

    def test_without_a_number_the_open_pr_on_the_sessions_patch_branch_is_graded(self):
        """A check must find the learner's PR without opening one: the head is patch/<stem>, read on GitHub."""
        gh = FakeGitHub(prs=[{"number": 7, "head": {"ref": "patch/lab-x"}}])
        repo = gh.REPO.split("/repos/", 1)[1]
        env = {**self.ENV, **GitHubContract.GH_ENV}
        row = self._row("SUCCESS", "PASSED_BY_POLICY")
        self.assertEqual(exit_code(wz.cmd_pullrequest_inspect, ["--repo", repo, "--require", "scanned"],
                                   wiz=FakeWiz(cloudEvents=_conn(row)), env=env, _gh_call=gh), 0)
        self.assertFalse([c for c in gh.calls if c[0] in ("POST", "PUT") and "access_tokens" not in c[1]],
                         "a check never mutates GitHub")
        gh = FakeGitHub(prs=[])
        self.assertEqual(exit_code(wz.cmd_pullrequest_inspect, ["--repo", repo, "--require", "scanned"],
                                   wiz=FakeWiz(cloudEvents=_conn(row)), env=env, _gh_call=gh), 1)

    def test_the_query_carries_an_explicit_time_window(self):
        """cloudEvents answers inside a default window when none is sent; a PR scanned earlier in a long
        session would read absent, so the verb names its own."""
        wiz = FakeWiz(cloudEvents=_conn(self._row("SUCCESS", "PASSED_BY_POLICY")))
        exit_code(wz.cmd_pullrequest_inspect, ["--repo", "x/y", "--number", "7", "--require", "scanned"],
                  wiz=wiz, env=self.ENV)
        sent = wiz.sent("cloudEvents")[0]["f"]
        self.assertEqual(sent["timestamp"], {"inLast": {"amount": 7, "unit": "DurationFilterValueUnitDays"}})

    def test_wait_re_reads_until_the_scan_lands(self):
        """php2shell-201's Action Board ran this seconds after opening the PR: one read saw no row and failed
        the run. --wait keeps reading on the interval; a 3 stops it at once; the deadline returns 1."""
        clock, reads = {"t": 1000.0}, []

        def events(_vars):
            reads.append(clock["t"])
            if clock["t"] - 1000.0 < 30:
                return _conn()
            return _conn(self._row("SUCCESS", "FAILED_BY_POLICY"))

        def run(argv, field):
            with mock.patch.object(wz.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s)), \
                 mock.patch.object(wz.time, "monotonic", lambda: clock["t"]):
                return exit_code(wz.cmd_pullrequest_inspect, ["--repo", "x/y", "--number", "7", *argv],
                                 wiz=FakeWiz(cloudEvents=field), env=self.ENV)

        self.assertEqual(run(["--require", "failed", "--wait", "120"], events), 0)
        self.assertEqual(len(reads), 3)
        clock["t"], reads[:] = 1000.0, []
        self.assertEqual(run(["--require", "failed", "--wait", "10"], events), 1)
        clock["t"] = 1000.0
        self.assertEqual(run(["--require", "scanned", "--wait", "120"],
                             lambda _v: _conn(self._row("SKIPPED", None))), 3)
        self.assertEqual(run(["--require", "failed"], events), 1)

    def test_the_newest_row_for_the_pr_wins(self):
        old = self._row("PENDING", None, ts="2026-10-18T18:00:03Z")
        new = self._row("SUCCESS", "PASSED_BY_POLICY", ts="2026-10-18T18:04:00Z")
        self.assertEqual(self._code(["--require", "scanned"], old, new), 0)
        self.assertEqual(self._code(["--require", "scanned"], new, old), 0)


class GitHubContract(unittest.TestCase):
    """The code-lab verbs against GitHub: `slot claim` takes the first free pool slot once per session,
    `slot release` drops the session's claims, `patch open` opens the Dockerfile PR once. Any GitHub
    fault is 3; a missing App secret is 3 before any request."""

    GH_ENV: typing.ClassVar = _gh_app_env()
    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "s1", **GH_ENV}
    STEM = "lab-s1"

    def _run(self, fn, argv, gh, out=None, err=None, env=None, _gh_call=None):
        rc = exit_code(fn, argv, env=self.ENV if env is None else env, out=out, err=err, _gh_call=_gh_call or gh)
        transcript = "\n".join(f"{m} {p} {json.dumps(b)}" for (m, p), b in zip(gh.calls, gh.bodies, strict=True))
        self.assertIsNone(re.search(r"refs/claims/|matching-refs/claims/", transcript))
        return rc

    def test_claim_takes_the_first_free_slot_and_is_idempotent_per_session(self):
        gh, out = FakeGitHub(claims={"01": "lab-other"}), io.StringIO()
        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh, out=out), 0)
        self.assertEqual(gh.claims, {"01": "lab-other", "02": self.STEM})
        self.assertIn("SLOT=02\n", out.getvalue())
        self.assertIn("REPO=wiz-training/te-code-juice-shop-101-02\n", out.getvalue())
        posts = len([c for c in gh.calls if c == ("POST", f"{gh.CONTROL}/git/refs")])
        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh), 0)
        again = len([c for c in gh.calls if c == ("POST", f"{gh.CONTROL}/git/refs")])
        self.assertEqual(again, posts, "a held claim is not re-posted")

    def test_claim_with_no_free_slot_is_1(self):
        gh = FakeGitHub(claims={"01": "lab-a", "02": "lab-b"},
                        claim_ages={"01": wz.CLAIM_TTL_S - 60, "02": 10})
        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh), 1)
        self.assertEqual(gh.claims, {"01": "lab-a", "02": "lab-b"})

    def test_claim_evicts_a_claim_older_than_claim_ttl(self):
        gh, out = FakeGitHub(
            claims={"01": "lab-old", "02": "lab-fresh"},
            claim_ages={"01": wz.CLAIM_TTL_S + 60, "02": 60},
            prs=[{"number": 7, "state": "open", "head": {"ref": "patch/lab-old"}}],
            branches={"main": "mainsha", "patch/lab-old": "oldsha"},
        ), io.StringIO()
        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh, out=out), 0)
        self.assertEqual(gh.claims, {"01": self.STEM, "02": "lab-fresh"})
        self.assertIn("SLOT=01\n", out.getvalue())
        self.assertIn(("PATCH", f"{gh.CONTROL}/git/refs/{wz.CLAIM_NS}/juice-shop-101/slot-01"), gh.calls)
        self.assertFalse([p for m, p in gh.calls if m == "DELETE" and p.startswith(gh.CONTROL)])
        self.assertEqual(gh.prs[0]["state"], "closed")
        self.assertNotIn("patch/lab-old", gh.branches)

        # (a) Contended eviction returns 422 (non-fast-forward): no DELETE is issued, and the claimer
        # moves on to the next free slot, or exits 1 when none remain.
        gh_next, out_next = FakeGitHub(
            claims={"01": "lab-old"},
            claim_ages={"01": wz.CLAIM_TTL_S + 60},
            prs=[{"number": 7, "state": "open", "head": {"ref": "patch/lab-old"}}],
            branches={"main": "mainsha", "patch/lab-old": "oldsha"},
        ), io.StringIO()

        def raced_next(method, path, body=None, token=None):
            if method == "PATCH" and path.endswith("/slot-01"):
                gh_next.claim_shas["01"] = "sha-winner"
                gh_next.claims["01"] = "lab-winner"
            return gh_next(method, path, body, token)

        self.assertEqual(
            self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh_next, out=out_next, _gh_call=raced_next), 0
        )
        self.assertIn("SLOT=02\n", out_next.getvalue())
        self.assertEqual(gh_next.claims, {"01": "lab-winner", "02": self.STEM})
        self.assertFalse([m for m, _ in gh_next.calls if m == "DELETE"])
        self.assertEqual(gh_next.prs[0]["state"], "open")

        gh_full = FakeGitHub(
            claims={"01": "lab-old", "02": "lab-fresh"},
            claim_ages={"01": wz.CLAIM_TTL_S + 60, "02": 60},
        )

        def raced_full(method, path, body=None, token=None):
            if method == "PATCH" and path.endswith("/slot-01"):
                gh_full.claim_shas["01"] = "sha-winner"
                gh_full.claims["01"] = "lab-winner"
            return gh_full(method, path, body, token)

        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh_full, _gh_call=raced_full), 1)
        self.assertEqual(gh_full.claims, {"01": "lab-winner", "02": "lab-fresh"})
        self.assertFalse([m for m, _ in gh_full.calls if m == "DELETE"])

    def test_claim_filters_non_numeric_suffixes_paginates_org_repos_and_reuses_fresh_commit(self):
        # Prefix-sharing repos without a pure numeric slot suffix must not be treated as pool slots.
        gh_suffix, out_suffix = FakeGitHub(
            slots=("02",),
            extra_repos=("te-code-juice-shop-101-v2-01", "te-code-juice-shop-101-extra", "te-code-juice-shop-101-"),
        ), io.StringIO()
        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh_suffix, out=out_suffix), 0)
        self.assertIn("SLOT=02\n", out_suffix.getvalue())
        self.assertEqual(gh_suffix.claims, {"02": self.STEM})

        # Public org repo listing paginates past 100 items and stops on the first short page.
        filler = [f"other-repo-{i:03d}" for i in range(105)] + ["te-code-juice-shop-101-01"]
        gh_paged, out_paged = FakeGitHub(slots=("02",), extra_repos=filler), io.StringIO()
        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh_paged, out=out_paged), 0)
        self.assertIn("SLOT=01\n", out_paged.getvalue())
        repo_gets = [p for m, p in gh_paged.calls if m == "GET" and p.startswith("/orgs/wiz-training/repos")]
        self.assertEqual(len(repo_gets), 2)
        self.assertIn("page=1", repo_gets[0])
        self.assertIn("page=2", repo_gets[1])

        # Safety cap: an endpoint that returns 100 repos on every page exits 3 rather than looping forever.
        def endless_repos(method, path, body=None, token=None):
            if path.startswith("/orgs/wiz-training/repos"):
                gh_paged.calls.append((method, path))
                gh_paged.bodies.append(body)
                return 200, [{"name": f"other-{i}"} for i in range(100)]
            return gh_paged(method, path, body, token)

        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh_paged, _gh_call=endless_repos), 3)

        # Contended unclaimed slots reuse one fresh root commit instead of POST /git/commits per 422.
        gh_race, out_race = FakeGitHub(slots=("01", "02", "03")), io.StringIO()

        def contend_first_two(method, path, body=None, token=None):
            if method == "POST" and path == f"{gh_race.CONTROL}/git/refs":
                if body["ref"].endswith("/slot-01"):
                    gh_race.claims["01"] = "lab-r1"
                elif body["ref"].endswith("/slot-02"):
                    gh_race.claims["02"] = "lab-r2"
            return gh_race(method, path, body, token)

        self.assertEqual(
            self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh_race,
                      out=out_race, _gh_call=contend_first_two),
            0,
        )
        self.assertIn("SLOT=03\n", out_race.getvalue())
        self.assertEqual(gh_race.claims, {"01": "lab-r1", "02": "lab-r2", "03": self.STEM})
        commit_posts = [b for (m, p), b in zip(gh_race.calls, gh_race.bodies, strict=True)
                        if m == "POST" and p == f"{gh_race.CONTROL}/git/commits"]
        self.assertEqual(len(commit_posts), 1)
        self.assertEqual(commit_posts[0]["parents"], [])
        ref_shas = [b["sha"] for (m, p), b in zip(gh_race.calls, gh_race.bodies, strict=True)
                    if m == "POST" and p == f"{gh_race.CONTROL}/git/refs"]
        self.assertEqual(len(ref_shas), 3)
        self.assertEqual(len(set(ref_shas)), 1)

    def test_release_drops_only_this_sessions_claims_and_closes_its_patch_pr_and_branch(self):
        gh = FakeGitHub(
            claims={"01": "lab-other", "02": self.STEM},
            prs=[{"number": 6, "state": "open", "head": {"ref": "patch/lab-other"}},
                 {"number": 7, "state": "open", "head": {"ref": f"patch/{self.STEM}"}}],
            branches={"main": "mainsha", "patch/lab-other": "osha", f"patch/{self.STEM}": "ssha"},
        )
        self.assertEqual(self._run(wz.cmd_slot_release, ["--lab", "juice-shop-101"], gh), 0)
        self.assertEqual(gh.claims, {"01": "lab-other"})
        self.assertEqual(gh.prs[0]["state"], "open")
        self.assertEqual(gh.prs[1]["state"], "closed")
        self.assertEqual(gh.branches, {"main": "mainsha", "patch/lab-other": "osha"})
        gh2 = FakeGitHub(claims={"01": "lab-other"})
        self.assertEqual(self._run(wz.cmd_slot_release, ["--lab", "juice-shop-101"], gh2), 0)
        self.assertFalse([c for c in gh2.calls if c[0] in ("DELETE", "PATCH")])

    def test_patch_open_rewrites_user_root_on_its_own_branch_and_opens_one_pr(self):
        gh, out, err = FakeGitHub(), io.StringIO(), io.StringIO()
        repo = gh.REPO.split("/repos/", 1)[1]
        self.assertEqual(self._run(wz.cmd_patch_open, ["--repo", repo], gh, out=out, err=err), 0)
        self.assertIn("PR_NUMBER=7\n", out.getvalue())
        self.assertIn(f"PR_URL=https://github.com/{repo}/pull/7\n", out.getvalue())
        self.assertIn("- USER root\n+ USER node\n", err.getvalue())
        self.assertIn(f"patch/{self.STEM}", gh.branches)
        put = gh.puts[-1]
        body = base64.b64decode(put["content"]).decode()
        self.assertIn("USER node\n", body)
        self.assertNotIn("USER root", body)
        self.assertEqual(put["branch"], f"patch/{self.STEM}")
        out2, err2 = io.StringIO(), io.StringIO()
        self.assertEqual(self._run(wz.cmd_patch_open, ["--repo", repo], gh, out=out2, err=err2), 0)
        self.assertIn(f"PR_URL=https://github.com/{repo}/pull/7\n", out2.getvalue())
        self.assertIn("- USER root\n+ USER node\n", err2.getvalue())
        self.assertEqual(len(gh.prs), 1, "a second run finds the PR, never opens another")

    def test_patch_open_resets_existing_branch_when_retried_after_dockerfile_put(self):
        gh = FakeGitHub()
        repo = gh.REPO.split("/repos/", 1)[1]

        def fail_on_pr_post(method, path, body=None, token=None):
            if method == "POST" and path == f"{gh.REPO}/pulls":
                raise wz.WizlabError(3, "GitHub 502 on POST pulls")
            return gh(method, path, body, token)

        self.assertEqual(self._run(wz.cmd_patch_open, ["--repo", repo], gh, _gh_call=fail_on_pr_post), 3)
        self.assertEqual(gh.prs, [])
        self.assertNotEqual(gh.branches[f"patch/{self.STEM}"], "mainsha")

        out = io.StringIO()
        self.assertEqual(self._run(wz.cmd_patch_open, ["--repo", repo], gh, out=out), 0)
        self.assertIn("PR_NUMBER=7\n", out.getvalue())
        self.assertIn(("PATCH", f"{gh.REPO}/git/refs/heads/patch/{self.STEM}"), gh.calls)
        self.assertEqual(len(gh.prs), 1)
        patch_idx = gh.calls.index(("PATCH", f"{gh.REPO}/git/refs/heads/patch/{self.STEM}"))
        self.assertEqual(gh.bodies[patch_idx], {"sha": "mainsha", "force": True})

        calls_before = len(gh.calls)
        out2 = io.StringIO()
        self.assertEqual(self._run(wz.cmd_patch_open, ["--repo", repo], gh, out=out2), 0)
        self.assertIn("PR_NUMBER=7\n", out2.getvalue())
        writes = [m for m, p in gh.calls[calls_before:]
                  if m in ("POST", "PUT", "PATCH") and "access_tokens" not in p]
        self.assertEqual(writes, [])

    def test_patch_open_with_nothing_to_patch_is_1(self):
        gh = FakeGitHub(dockerfile="FROM x\nUSER node\n")
        self.assertEqual(self._run(wz.cmd_patch_open, ["--repo", gh.REPO.split("/repos/", 1)[1]], gh), 1)

    def test_a_github_fault_is_3_and_a_missing_app_secret_is_3_before_any_request(self):
        gh = FakeGitHub(fail=True)
        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh), 3)
        gh = FakeGitHub()
        no_app = {"INSTRUQT_SESSION_ID": "s1"}
        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh, env=no_app), 3)
        self.assertEqual(gh.calls, [])
        bad_pem = {"INSTRUQT_SESSION_ID": "s1",
                   "WIZ_LABS_GH_APP": json.dumps({"app_id": "1", "install_id": "2",
                                                  "key": base64.b64encode(b"not-a-pem").decode()})}
        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], gh, env=bad_pem), 3)
        self.assertEqual(gh.calls, [])
        with mock.patch.dict(wz.os.environ, bad_pem, clear=True), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(wz._reap_slots("lab-bapr82q9xmm5", True), (wz.Counter({wz.DEFERRED: 1}), 0))
        err = io.StringIO()
        http_403 = urllib.error.HTTPError("https://api.github.com/x", 403, "Forbidden", None,
                                          io.BytesIO(b"<html>403 Forbidden</html>"))
        with mock.patch.object(wz.urllib.request, "urlopen", side_effect=http_403):
            code = exit_code(wz.cmd_slot_claim, ["--lab", "juice-shop-101"], env=self.ENV, err=err)
        self.assertEqual(code, 3)
        self.assertIn("GitHub 403", err.getvalue())
        self.assertIn("<html>403 Forbidden</html>", err.getvalue())
        http_403_reap = urllib.error.HTTPError("https://api.github.com/x", 403, "Forbidden", None,
                                               io.BytesIO(b"<html>403 Forbidden</html>"))
        wz._TOKEN.clear()
        with mock.patch.dict(wz.os.environ, self.ENV, clear=True), \
             mock.patch.object(wz.urllib.request, "urlopen", side_effect=http_403_reap), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(wz._reap_slots("lab-bapr82q9xmm5", True), (wz.Counter({wz.DEFERRED: 1}), 0))

    def test_bad_lab_or_repo_is_2_before_any_request(self):
        gh = FakeGitHub()
        self.assertEqual(self._run(wz.cmd_slot_claim, ["--lab", "Bad Lab"], gh), 2)
        self.assertEqual(self._run(wz.cmd_patch_open, ["--repo", "noslash"], gh), 2)
        self.assertEqual(gh.calls, [])


class IdpContract(unittest.TestCase):
    """The `user` verbs against the per-tenant IdP adapter (`wizlab.idp`): ensure creates and publishes
    credentials; inspect grades existence; missing IdP env or transport failure is 3; `inspect --wiz` and
    `delete` reach Wiz only without IdP secrets. Adding a second IdP appends its fake to `FAKES`."""

    FAKES: typing.ClassVar = (FakeOkta,)
    SESSION = "s1"
    LOGIN = "lab-s1"
    WIZ_EMAIL = "lab-s1@wizlabs.cloudseclabs.io"
    WIZ_USER: typing.ClassVar = dict(InspectContract.USER, email=WIZ_EMAIL)

    # (case, verb, argv, seeded_users, fail, idp_env, extra_env, wiz_users, want_code, want_logins,
    #  want_idp_calls, want_published)
    ROWS: typing.ClassVar = (
        ("ensure creates and publishes credentials", ("user", "ensure"), ["--profile", "wiz-global-reader"],
         (), False, "full", {}, (), 0, [LOGIN], 1, True),
        ("ensure accepts LAB_PROFILE env", ("user", "ensure"), [],
         (), False, "full", {"LAB_PROFILE": "wiz-global-reader"}, (), 0, [LOGIN], 1, True),
        ("ensure requires profile", ("user", "ensure"), [],
         (), False, "full", {}, (), 2, [], 0, False),
        ("ensure missing IdP env is 3", ("user", "ensure"), ["--profile", "wiz-global-reader"],
         (), False, "each_missing", {}, (), 3, [], 0, False),
        ("ensure missing both IdP env and profile/session is 3", ("user", "ensure"), [],
         (), False, "no_session_or_idp", {}, (), 3, [], 0, False),
        ("inspect present is 0", ("user", "inspect"), [],
         (LOGIN,), False, "full", {}, (), 0, [LOGIN], 1, False),
        ("inspect absent is 1", ("user", "inspect"), [],
         (), False, "full", {}, (), 1, [], 1, False),
        ("inspect missing IdP env is 3", ("user", "inspect"), [],
         (LOGIN,), False, "each_missing", {}, (), 3, [LOGIN], 0, False),
        ("inspect missing both IdP env and session is 3", ("user", "inspect"), [],
         (), False, "no_session_or_idp", {}, (), 3, [], 0, False),
        ("ensure transport error is 3", ("user", "ensure"), ["--profile", "wiz-global-reader"],
         (), True, "full", {}, (), 3, [], 1, False),
        ("inspect transport error is 3", ("user", "inspect"), [],
         (), True, "full", {}, (), 3, [], 1, False),
        # Okta expires its own lab users; reap.sh and reap.yml run `user delete` and `user inspect --wiz`
        # with the tenant pair only, without OKTA_WF_* in the environment.
        ("delete never reaches IdP and needs no IdP env", ("user", "delete"), [],
         (LOGIN,), False, "none", {}, (), 0, [LOGIN], 0, False),
        ("inspect --wiz reads Wiz users without IdP env", ("user", "inspect"), ["--wiz"],
         (LOGIN,), False, "none", {}, (WIZ_USER,), 0, [LOGIN], 0, False),
    )

    def _envs(self, fake_cls, mode, extra_env):
        tenant = {"WIZ_TENANT": fake_cls.TENANT} if getattr(fake_cls, "TENANT", None) else {}
        base = {"INSTRUQT_SESSION_ID": self.SESSION, **tenant, **extra_env}
        if mode == "full":
            return [{**base, **fake_cls.ENV}]
        if mode == "none":
            return [base]
        if mode == "no_session_or_idp":
            return [{**tenant, **extra_env}]
        if mode == "each_missing":
            return [{**base, **{k: v for k, v in fake_cls.ENV.items() if k != drop}} for drop in fake_cls.ENV]
        raise AssertionError(f"unknown idp_env mode {mode!r}")

    def test_contract_rows(self):
        self.assertIsInstance(wz.idp.for_tenant("TBCMP"), wz.idp.okta.OktaAdapter)
        for fake_cls in self.FAKES:
            for (case, verb, argv, seeded, fail, idp_env, extra_env, wiz_users,
                 want_code, want_logins, want_calls, want_published) in self.ROWS:
                for env in self._envs(fake_cls, idp_env, extra_env):
                    with self.subTest(fake=fake_cls.__name__, case=case, env=sorted(env)):
                        fake = fake_cls(seeded, fail=fail)
                        wiz = FakeWiz(users=_conn(*wiz_users))
                        out = io.StringIO()
                        code = exit_code(wz.VERBS[verb], argv, wiz=wiz, env=env, out=out, **{fake_cls.SEAM: fake})
                        self.assertEqual(code, want_code)
                        self.assertEqual(fake.logins, want_logins)
                        self.assertEqual(len(fake.calls), want_calls)
                        if want_published:
                            # The published user is the email the IdP composed, not the stem wizlab sent.
                            self.assertIn(f"WIZ_USER={self.LOGIN}@{fake_cls.DOMAIN}", out.getvalue())
                            self.assertRegex(out.getvalue(), r"WIZ_PWD=\S{8,}")
                        if argv == ["--wiz"]:
                            self.assertEqual(wiz.sent("users")[0]["search"], self.WIZ_EMAIL)

    def test_the_password_never_reaches_stdout_under_an_exec(self):
        """The platform captures an exec's stdout into `instruqt lab logs`, so every play of
        te-code-juice-shop-101 published the learner's password there, readable for the life of the
        lab (session xb6gwe13tmrn, `provision_user: WIZ_PWD=...` at INFO). The note reads
        $EXEC_OUTPUT, so the value belongs only in the file."""
        for fake_cls in self.FAKES:
            with self.subTest(fake=fake_cls.__name__), tempfile.NamedTemporaryFile("r+") as f:
                fake, out = fake_cls(), io.StringIO()
                tenant = {"WIZ_TENANT": fake_cls.TENANT} if getattr(fake_cls, "TENANT", None) else {}
                env = {"INSTRUQT_SESSION_ID": self.SESSION, **tenant, **fake_cls.ENV, "EXEC_OUTPUT": f.name}
                self.assertEqual(
                    exit_code(wz.cmd_user_ensure, ["--profile", "wiz-global-reader"],
                              wiz=FakeWiz(), env=env, out=out, **{fake_cls.SEAM: fake}), 0)
                written = f.read()
                self.assertRegex(written, r"WIZ_PWD=\S{8,}")          # the note still gets it
                self.assertNotIn(written.split("WIZ_PWD=")[1].strip(), out.getvalue())
                self.assertIn("WIZ_PWD=<redacted>", out.getvalue())   # the key still shows the verb ran

    def test_inspect_retries_transient_router_fault_while_ensure_submits_once(self):
        env = {"INSTRUQT_SESSION_ID": self.SESSION, **FakeOkta.ENV}
        ok_cm = mock.MagicMock()
        ok_cm.__enter__.return_value.read.return_value = b'{"okta_user_id": "oid-1"}'
        e1 = urllib.error.HTTPError("https://okta.wf/invoke", 503, "boom", None, io.BytesIO(b"busy"))
        op_read = mock.MagicMock(side_effect=[e1, ok_cm])
        with mock.patch.object(wz.urllib.request, "urlopen", op_read), mock.patch.object(wz.time, "sleep"):
            self.assertEqual(exit_code(wz.cmd_user_inspect, [], env=env), 0)
        self.assertEqual(op_read.call_count, 2)
        req_read = op_read.call_args[0][0]
        self.assertEqual(json.loads(req_read.data), {"action": "inspect", "login": self.LOGIN})
        self.assertEqual(req_read.get_header("X-api-client-token"), FakeOkta.ENV["OKTA_WF_CLIENT_TOKEN"])

        e_fail1 = urllib.error.HTTPError("https://okta.wf/invoke", 503, "boom", None, io.BytesIO(b"busy"))
        e_fail2 = urllib.error.HTTPError("https://okta.wf/invoke", 503, "boom", None, io.BytesIO(b"busy"))
        e_fail3 = urllib.error.HTTPError("https://okta.wf/invoke", 503, "boom", None, io.BytesIO(b"busy"))
        op_exhaust = mock.MagicMock(side_effect=[e_fail1, e_fail2, e_fail3])
        with mock.patch.object(wz.urllib.request, "urlopen", op_exhaust), mock.patch.object(wz.time, "sleep"):
            self.assertEqual(exit_code(wz.cmd_user_inspect, [], env=env), 3)
        self.assertEqual(op_exhaust.call_count, 2)

        e_mut = urllib.error.HTTPError("https://okta.wf/invoke", 503, "boom", None, io.BytesIO(b"busy"))
        op_mut, err = mock.MagicMock(side_effect=e_mut), io.StringIO()
        with mock.patch.object(wz.urllib.request, "urlopen", op_mut), mock.patch.object(wz.time, "sleep"):
            code = exit_code(wz.cmd_user_ensure, ["--profile", "wiz-global-reader"], env=env, err=err)
        self.assertEqual((code, op_mut.call_count), (3, 1))
        req_mut = op_mut.call_args[0][0]
        mut_body = json.loads(req_mut.data)
        self.assertEqual(set(mut_body), {"action", "profile", "login", "password", "participant_id"})
        self.assertEqual(
            {k: mut_body[k] for k in ("action", "profile", "login", "participant_id")},
            {"action": "create", "profile": "wiz-global-reader", "login": self.LOGIN, "participant_id": "manual"},
        )
        self.assertIn("not resubmitted", err.getvalue())
        self.assertNotIn("re-run the same ensure", err.getvalue())

    def test_gen_password_is_20_chars_with_all_four_character_classes_guaranteed(self):
        with mock.patch.object(_owner("_gen_password").secrets, "choice", side_effect=lambda s: s[-1]):
            pwd = wz._gen_password()
        self.assertEqual(len(pwd), 20)
        self.assertTrue(any(c.isupper() for c in pwd))
        self.assertTrue(any(c.islower() for c in pwd))
        self.assertTrue(any(c.isdigit() for c in pwd))
        self.assertIn("!", pwd)


class AuthorTools(unittest.TestCase):
    LAB_USER: typing.ClassVar = {"id": "okta-chronical_lab-s1@wizlabs.cloudseclabs.io",
                                 "email": "lab-s1@wizlabs.cloudseclabs.io", "identityProviderTypeV2": "SSO",
                                 "identityProviderV2": {"name": "Okta-Chronical"}}
    IDP_CONFIG: typing.ClassVar = staticmethod(
        lambda v: {"idpLoginUrl": f"https://app.wiz.io/idp-login?clientId=c1&idp={v['name']}",
                   "ssoUrl": "https://t-x.auth.us-east-1.amazoncognito.com/saml2/idpresponse"})
    RELAY: typing.ClassVar = staticmethod(
        lambda name: {"name": name, "relayState": f"client_id=c1&identity_provider={name}"
                      "&redirect_uri=https://auth.app.wiz.io/api/idp-init-callback/t&response_type=code&scope=openid"})
    AUTHORIZE: typing.ClassVar = ("https://t-x.auth.us-east-1.amazoncognito.com/oauth2/authorize?client_id=c1"
                                  "&identity_provider={idp}&redirect_uri=https://auth.app.wiz.io/api/idp-init-callback/t"
                                  "&response_type=code&scope=openid")

    def test_login_url_is_derived_from_the_lab_domains_identity_provider(self):
        """No per-tenant secret: the IdP is the one the lab domain's users sign in through; the URL is the
        Cognito authorize route — the config's ssoUrl host plus the provider's relayState — because the
        portal idp-login entrypoint answers 403 at Cognito's hosted login for the lab user."""
        wiz = FakeWiz(users=_conn(self.LAB_USER), samlIdentityProviders=_conn(self.RELAY("Okta-Chronical")),
                      samlIdentityProviderConfig=self.IDP_CONFIG)
        out = io.StringIO()
        self.assertEqual(exit_code(wz.cmd_user_login_url, [], wiz=wiz, env={}, out=out), 0)
        self.assertEqual(out.getvalue().strip(), self.AUTHORIZE.format(idp="Okta-Chronical"))
        self.assertEqual(wiz.sent("users")[0]["search"], "@wizlabs.cloudseclabs.io")
        self.assertEqual(wiz.sent("samlIdentityProviderConfig")[0]["name"], "Okta-Chronical")

    def test_login_url_route_env_selects_the_portal_entrypoint(self):
        """WIZ_<T>_LOGIN_ROUTE=idp-login for a tenant whose Cognito app client refuses the lab user's SAML
        hand-back on the authorize route."""
        wiz = FakeWiz(users=_conn(self.LAB_USER), samlIdentityProviders=_conn(self.RELAY("Okta-Chronical")),
                      samlIdentityProviderConfig=self.IDP_CONFIG)
        out = io.StringIO()
        env = {"WIZ_LOGIN_ROUTE": "idp-login"}
        self.assertEqual(exit_code(wz.cmd_user_login_url, [], wiz=wiz, env=env, out=out), 0)
        self.assertEqual(out.getvalue().strip(), "https://app.wiz.io/idp-login?clientId=c1&idp=Okta-Chronical")

    def test_login_url_takes_the_only_identity_provider_when_no_lab_user_exists_yet(self):
        wiz = FakeWiz(users=_conn(), samlIdentityProviders=_conn(self.RELAY("Only-IdP")),
                      samlIdentityProviderConfig=self.IDP_CONFIG)
        out = io.StringIO()
        self.assertEqual(exit_code(wz.cmd_user_login_url, [], wiz=wiz, env={}, out=out), 0)
        self.assertIn("identity_provider=Only-IdP", out.getvalue())

    def test_login_url_with_several_providers_and_no_lab_user_is_2_naming_them(self):
        wiz = FakeWiz(users=_conn(), samlIdentityProviders=_conn({"name": "A"}, {"name": "B"}))
        err = io.StringIO()
        self.assertEqual(exit_code(wz.cmd_user_login_url, [], wiz=wiz, env={}, err=err), 2)
        self.assertIn("A", err.getvalue())
        self.assertIn("B", err.getvalue())

    def test_login_url_env_idp_name_skips_the_user_lookup(self):
        wiz = FakeWiz(samlIdentityProviders=_conn(self.RELAY("Pinned")), samlIdentityProviderConfig=self.IDP_CONFIG)
        out = io.StringIO()
        self.assertEqual(exit_code(wz.cmd_user_login_url, [], wiz=wiz, env={"WIZ_SSO_IDP_NAME": "Pinned"}, out=out), 0)
        self.assertIn("identity_provider=Pinned", out.getvalue())
        self.assertEqual(wiz.sent("users"), [])

    def test_login_url_is_the_override_or_the_env_pair_or_3(self):
        out = io.StringIO()
        self.assertEqual(exit_code(wz.cmd_user_login_url, [], env={"WIZ_LOGIN_URL": "https://pinned"}, out=out), 0)
        self.assertEqual(out.getvalue().strip(), "https://pinned")
        # No literal per tenant in a public image: a tid alone builds nothing.
        self.assertEqual(exit_code(wz.cmd_user_login_url, [], wiz=FakeWiz(tid="t1"), env={}), 3)
        self.assertEqual(exit_code(wz.cmd_user_login_url, [], env={"WIZ_TENANT": "NOPE"}), 3)
        out = io.StringIO()
        env = {"WIZ_TENANT": "NEW", "WIZ_NEW_COGNITO_SUFFIX": "zz9", "WIZ_NEW_SSO_CLIENT_ID": "cid9"}
        self.assertEqual(exit_code(wz.cmd_user_login_url, [], wiz=FakeWiz(tid="t1"), env=env, out=out), 0)
        self.assertIn("t1-zz9.auth.", out.getvalue())
        self.assertIn("client_id=cid9", out.getvalue())
        # The portal idp-login entrypoint wins over the Cognito shape when its client id is set.
        out = io.StringIO()
        env = {"WIZ_TENANT": "NEW", "WIZ_NEW_IDP_LOGIN_CLIENT_ID": "pc9", "WIZ_NEW_SSO_IDP_NAME": "Okta-Chronical"}
        self.assertEqual(exit_code(wz.cmd_user_login_url, [], env=env, out=out), 0)
        self.assertEqual(out.getvalue().strip(), "https://app.wiz.io/idp-login?clientId=pc9&idp=Okta-Chronical")
        # One WIZ_<T>_DOMAIN moves every host: the portal entrypoint and the auth URL follow the API's.
        out = io.StringIO()
        env["WIZ_NEW_DOMAIN"] = "demo.wiz.io"
        self.assertEqual(exit_code(wz.cmd_user_login_url, [], env=env, out=out), 0)
        self.assertTrue(out.getvalue().startswith("https://demo.wiz.io/idp-login?"), out.getvalue())
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(wz.auth_url(), "https://auth.demo.wiz.io/oauth/token")


class PureParsing(unittest.TestCase):
    def test_as_list(self):
        self.assertEqual(wz._as_list(None), [])
        self.assertEqual(wz._as_list("x"), ["x"])
        self.assertEqual(wz._as_list(["a", "b"]), ["a", "b"])

    def test_principals(self):
        self.assertEqual(wz._principals({"Principal": "svc"}), ["svc"])
        self.assertEqual(wz._principals({"Principal": {"AWS": ["a", "b"]}}), ["a", "b"])
        self.assertEqual(wz._principals({}), [])

    def test_grants_assume_role(self):
        for a in ("sts:AssumeRole", "sts:*", "*", "sts:Assume*"):
            self.assertTrue(wz._grants_assume_role({"Effect": "Allow", "Action": a}), a)
        self.assertFalse(wz._grants_assume_role({"Effect": "Deny", "Action": "sts:AssumeRole"}))
        self.assertFalse(wz._grants_assume_role({"Effect": "Allow", "Action": "s3:GetObject"}))

    def test_external_ids_operator_variants(self):
        # Breadth is load-bearing: every equality variant must be caught, or a role Wiz can assume
        # gets mis-graded as "no external id". StringLike must NOT match (it doesn't pin the value).
        tid = "6ca852a0"
        for op in ("StringEquals", "StringEqualsIgnoreCase", "ForAllValues:StringEquals"):
            stmt = _trust("d", tid, op=op)["Statement"][0]
            self.assertEqual(wz._external_ids(stmt), [tid], op)
        for key in ("sts:ExternalId", "STS:EXTERNALID", " sts:externalid "):
            stmt = _trust("d", tid, key=key)["Statement"][0]
            self.assertEqual(wz._external_ids(stmt), [tid], key)
        self.assertEqual(wz._external_ids(_trust("d", tid, op="StringLike")["Statement"][0]), [])

    def test_decode_trust_policy(self):
        pol = _trust("d", "x")
        self.assertEqual(wz._decode_trust_policy(pol), pol)                       # dict passthrough
        self.assertEqual(wz._decode_trust_policy(json.dumps(pol)), pol)           # json string
        self.assertEqual(wz._decode_trust_policy(urllib.parse.quote(json.dumps(pol))), pol)  # %-encoded
        self.assertIsNone(wz._decode_trust_policy("not json"))


class FlagParsing(unittest.TestCase):
    """`parse` is the one reader of argv: a flag's default, set and type live in FLAGS, not in handlers."""

    def test_present_absent_and_the_table_default(self):
        args = wz.parse(("code-scan", "inspect"), ["--tag-value", "v", "--timeout", "5", "--require", "published"])
        self.assertEqual((args.tag_value, args.timeout, args.interval, args.require, args.session),
                         ("v", 5, 10, "published", None))

    def test_a_switch_is_a_bool(self):
        self.assertTrue(wz.parse(("user", "reap"), ["--session", "s1", "--commit"]).commit)
        self.assertFalse(wz.parse(("user", "reap"), ["--session", "s1"]).commit)

    def test_a_missing_value_a_bad_type_or_a_stray_word_is_invocation_error(self):
        for verb, argv in ((("role", "inspect"), ["--role-name"]),
                           (("code-scan", "inspect"), ["--timeout", "soon"]),
                           (("sensor", "inspect"), ["lab-x"])):
            with self.subTest(argv=argv), exits() as cm:
                wz.parse(verb, argv)
            self.assertEqual(cm.code, 2)

    def test_the_next_flag_is_never_the_value(self):
        # `reap --session --commit` must not reap a session named "--commit" with commit silently off.
        with exits() as cm:
            wz.parse(("user", "reap"), ["--session", "--commit"])
        self.assertEqual(cm.code, 2)

    def test_an_unread_flag_for_a_branch_or_mode_is_2_naming_the_flag(self):
        # Every declared flag must be read on the path taken or refused with exit 2 naming the flag
        # (SPEC.md §Grammar). Covers the five mode-specific paths: workflow-run inspect --branch without
        # --require branch, connector inspect --outpost-* without --require outpost-bound, role inspect
        # --account-id on aws, user inspect --domain without --wiz, and user login-url --session.
        for fn, argv, flag in (
            (wz.cmd_workflowrun_inspect, ["--name", "lab-x", "--require", "completed", "--branch", "b"], "--branch"),
            (wz.cmd_connector_inspect, ["--account-id", "111111111111", "--outpost-id", "o1"], "--outpost-id"),
            (wz.cmd_connector_inspect,
             ["--account-id", "111111111111", "--require", "healthy", "--outpost-name", "lab-x"], "--outpost-name"),
            (wz.cmd_role_inspect, ["--account-id", "111111111111"], "--account-id"),
            (wz.cmd_user_inspect, ["--domain", "other.io"], "--domain"),
            (wz.cmd_user_login_url, ["--session", "s1"], "--session"),
        ):
            with self.subTest(fn=fn.__name__, argv=argv):
                err = io.StringIO()
                code = exit_code(fn, argv, wiz=FakeWiz(), env=InspectContract.ENV, err=err)
                self.assertEqual((code, flag in err.getvalue()), (2, True), err.getvalue())


class CliHelper(unittest.TestCase):
    def test_a_missing_or_hung_binary_is_environment_3(self):
        # Never 2 (an uncaught exception reads as the learner's fault) and never past the platform's own
        # check timeout.
        faults = (
            FileNotFoundError(),
            PermissionError("denied"),
            wz.subprocess.TimeoutExpired("aws", wz._CLI_TIMEOUT_S),
        )
        for fault in faults:
            with self.subTest(fault=type(fault).__name__), \
                 mock.patch.object(wz.subprocess, "run", side_effect=fault), exits() as cm:
                wz._cli("aws", "version")
            self.assertEqual(cm.code, 3)

    def test_aws_gcp_az_delegate_to_cli(self):
        proc = _proc(0, "ok")
        with mock.patch.object(_owner("_cli"), "_cli", return_value=proc) as cli:
            wz._aws("sts", "get-caller-identity")
            wz._gcp("auth", "list")
            wz._az("account", "show")
        calls = [c[0] for c in cli.call_args_list]
        self.assertEqual(calls[0][0], "aws")
        self.assertEqual(calls[1][0], "gcloud")
        self.assertEqual(calls[2][0], "az")


class ExitCodeContract(unittest.TestCase):
    def _urlopen_returning(self, body):
        cm = mock.MagicMock()
        cm.__enter__.return_value.read.return_value = body
        return mock.MagicMock(return_value=cm)

    def test_post_success(self):
        with mock.patch.object(wz.urllib.request, "urlopen", self._urlopen_returning(b'{"ok": true}')):
            self.assertEqual(wz._post("https://x/", "d", {}), {"ok": True})

    def test_post_transport_retries_then_exit_3(self):
        op = mock.MagicMock(side_effect=urllib.error.URLError("boom"))
        with mock.patch.object(wz.urllib.request, "urlopen", op), mock.patch.object(wz.time, "sleep"), \
             exits() as cm:
            wz._post("https://x/", "d", {}, attempts=3)
        self.assertEqual(cm.code, 3)
        self.assertEqual(op.call_count, 3)  # retried, not one-shot

    def test_post_4xx_fails_fast(self):
        err = urllib.error.HTTPError("u", 400, "bad", None, io.BytesIO(b"nope"))
        op = mock.MagicMock(side_effect=err)
        with mock.patch.object(wz.urllib.request, "urlopen", op), mock.patch.object(wz.time, "sleep"), \
             exits() as cm:
            wz._post("https://x/", "d", {}, attempts=3)
        self.assertEqual(cm.code, 3)
        self.assertEqual(op.call_count, 1)  # 4xx is not transient — no retry

    def test_post_400_graphql_errors_unwrap_only_for_graphql(self):
        payload = json.dumps({
            "errors": [
                {"message": 'Variable "$after" is never used.'},
                {"message": 'Cannot query field "dashboardWidgets" on type "Query".'},
            ]
        }).encode()
        op = mock.MagicMock(side_effect=urllib.error.HTTPError("u", 400, "bad", None, io.BytesIO(payload)))
        with mock.patch.object(wz.urllib.request, "urlopen", op):
            outcome, review = wz._reap_one("tok", "dc", "CreateDashboardWidget", "lab-s1-w", True)
        self.assertEqual(outcome, wz.UNKNOWN)
        self.assertIn("no handler", review)
        self.assertIn("dashboardWidgets", review)
        # Non-GraphQL callers (e.g. Okta, OAuth) still fail fast on HTTP 400 even with an errors key.
        op_non_gql = mock.MagicMock(side_effect=urllib.error.HTTPError("u", 400, "bad", None, io.BytesIO(payload)))
        with mock.patch.object(wz.urllib.request, "urlopen", op_non_gql), exits() as cm:
            wz._post("https://x/", "d", {}, attempts=3)
        self.assertEqual((cm.code, op_non_gql.call_count), (3, 1))
        # Regular api() callers still fail fast with exit 3 on GraphQL HTTP 400 validation errors.
        op_api = mock.MagicMock(side_effect=urllib.error.HTTPError("u", 400, "bad", None, io.BytesIO(payload)))
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")), \
             mock.patch.object(wz.urllib.request, "urlopen", op_api), exits() as cm_api:
            wz.api("query Q { dashboardWidgets { id } }", {})
        self.assertEqual((cm_api.code, op_api.call_count), (3, 1))
        # HTTP 400 with empty errors or non-JSON still dies even with graphql=True.
        for bad in (b"not json", b'{"errors": []}'):
            op_bad = mock.MagicMock(side_effect=urllib.error.HTTPError("u", 400, "bad", None, io.BytesIO(bad)))
            with self.subTest(bad=bad), mock.patch.object(wz.urllib.request, "urlopen", op_bad), exits() as cm_bad:
                wz._post("https://x/", "d", {}, attempts=3, graphql=True)
            self.assertEqual((cm_bad.code, op_bad.call_count), (3, 1))

    def test_post_errors_never_print_the_query_string(self):
        url = "https://router.example/api/flo/abc/invoke?clientToken=s3cr3t"
        for side in (urllib.error.HTTPError(url, 400, "bad", None, io.BytesIO(b"nope")),
                     urllib.error.HTTPError(url, 503, "busy", None, io.BytesIO(b"later")),
                     urllib.error.URLError("boom")):
            op = mock.MagicMock(side_effect=side)
            with self.subTest(side=type(side).__name__), mock.patch.object(wz.urllib.request, "urlopen", op), \
                 mock.patch.object(wz.time, "sleep"), self.assertRaises(wz.WizlabError) as cm:
                wz._post(url, {"action": "create"}, {}, attempts=1)
            self.assertIn("https://router.example/api/flo/abc/invoke", str(cm.exception))
            self.assertNotIn("s3cr3t", str(cm.exception))
            self.assertNotIn("clientToken", str(cm.exception))

    def test_post_guards_unreadable_error_body_and_non_dict_json_as_3(self):
        for status, want_calls in ((400, 1), (503, 3)):
            fp = mock.MagicMock()
            fp.read.side_effect = OSError("connection reset")
            err = urllib.error.HTTPError("u", status, "boom", None, fp)
            op = mock.MagicMock(side_effect=err)
            with self.subTest(status=status), \
                 mock.patch.object(wz.urllib.request, "urlopen", op), mock.patch.object(wz.time, "sleep"), \
                 exits() as cm:
                wz._post("https://x/", "d", {}, attempts=3)
            self.assertEqual((cm.code, op.call_count), (3, want_calls))
        for raw in (b"[]", b'"str"', b"null", b"123"):
            with self.subTest(raw=raw), \
                 mock.patch.object(wz.urllib.request, "urlopen", self._urlopen_returning(raw)), \
                 mock.patch.object(wz.time, "sleep"), exits() as cm:
                wz._post("https://x/", "d", {}, attempts=1)
            self.assertEqual(cm.code, 3)

    def test_main_bad_verb_is_invocation_error(self):
        with mock.patch.object(wz.sys, "argv", ["wizlab", "bogus", "verb"]), exits() as cm:
            wz.main()
        self.assertEqual(cm.code, 2)

    def test_main_guards_uncaught_exception_as_2(self):
        boom = mock.MagicMock(side_effect=RuntimeError("kaboom"))
        with mock.patch.dict(wz.VERBS, {("session", "verify"): boom}), \
             mock.patch.object(wz.sys, "argv", ["wizlab", "session", "verify"]), \
             exits() as cm:
            wz.main()
        self.assertEqual(cm.code, 2)  # bug, not a raw traceback exiting 1

    def test_a_handler_that_returns_is_exit_0(self):
        # The contract main() adopts when handlers stop calling sys.exit: a plain return is success.
        self.assertEqual(exit_code(lambda argv: None, []), 0)
        self.assertEqual(exit_code(lambda argv: wz.die(3, "x"), []), 3)

    def test_the_fake_tenant_drives_the_real_transport(self):
        # A GraphQL error from the tenant reaches the handler through api(), not through a patched api.
        wiz = FakeWiz(deployments=FakeWiz.error("denied"))
        err = io.StringIO()
        code = exit_code(wz.cmd_serviceaccount_inspect, ["--name", "lab-x"], wiz=wiz, err=err)
        self.assertEqual(code, 3)
        self.assertIn("denied", err.getvalue())
        self.assertEqual([f for f, _ in wiz.calls], ["deployments"])

    def test_fake_wiz_rejects_unbalanced_delimiters_and_undeclared_variables(self):
        wiz = FakeWiz(connectors={"totalCount": 0})
        url = wz.api_url("dc")
        for bad_doc, bad_vars in (
            ("query Q { connectors { id }", {}),
            ("query Q { connectors { id } }}", {}),
            ("query Q($x: String { connectors { id } }", {"x": "1"}),
            ("query Q { connectors(first: 10 { id } }", {}),
            ("query Q($a: String) { connectors { id } }", {"a": "1", "b": "2"}),
            ("{ connectors { id } }", {"after": "c1"}),
        ):
            with self.subTest(doc=bad_doc, vars=bad_vars), self.assertRaises(AssertionError):
                wiz(url, {"query": bad_doc, "variables": bad_vars}, {})
        ok_doc = 'query Q($after: String) { # ignore ( {\n connectors(filterBy: { search: "a{b(c" }) { totalCount } }'
        self.assertEqual(wiz(url, {"query": ok_doc, "variables": {}}, {}), {"data": {"connectors": {"totalCount": 0}}})

    def test_main_reports_a_wizlab_error_once_with_its_code(self):
        err = io.StringIO()
        with mock.patch.object(wz.sys, "argv", ["wizlab", "policy", "inspect"]), \
             contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            wz.main()
        self.assertEqual(cm.exception.code, 2)
        self.assertEqual(err.getvalue().count("wizlab:"), 1)
        self.assertIn("--name", err.getvalue())

    def test_a_flag_the_verb_does_not_read_is_invocation_error_2(self):
        # A misspelled flag was ignored, so a check graded on the default it meant to override.
        err = io.StringIO()
        with mock.patch.object(wz.sys, "argv", ["wizlab", "sensor", "inspect", "--requier", "active"]), \
             contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            wz.main()
        self.assertEqual(cm.exception.code, 2)
        self.assertIn("--requier", err.getvalue())
        self.assertIn("--require", err.getvalue())

    def test_every_verb_declares_its_flags_and_every_flag_read_is_declared(self):
        self.assertEqual(set(wz.FLAGS), set(wz.VERBS))
        src = "".join(pathlib.Path(m.__file__).read_text() for m in _MODULES)
        read = {"--" + a.replace("_", "-") for a in re.findall(r"\bargs\.([a-z_]+)", src)}
        declared = set().union(*wz.FLAGS.values())
        self.assertEqual(read - declared, set())

    def test_module_names_do_not_collide_across_package(self):
        """wizlab.__init__ flattens MODULES into package globals and _owner assumes each non-module
        symbol has a single defining module."""
        seen, collisions = {}, {}
        for m in _MODULES:
            for k, v in vars(m).items():
                if k.startswith("__") or isinstance(v, types.ModuleType):
                    continue
                if k in seen:
                    collisions.setdefault(k, [seen[k]]).append(m.__name__)
                else:
                    seen[k] = m.__name__
        self.assertEqual(collisions, {})

    def test_every_flag_in_measurements_yaml_is_declared(self):
        """measurements.yaml carried `--assert-exists` and `--assert-ok` after connector inspect standardized
        on `--require exists|healthy`."""
        root = pathlib.Path(__file__).resolve().parent.parent
        text = (root / "measurements.yaml").read_text()
        cited = set(re.findall(r"(?<!rescan )(?<![a-zA-Z0-9_-])(--[a-z][a-z0-9-]*)", text))
        declared = set().union(*wz.FLAGS.values()) | {"--check"}
        self.assertEqual(cited - declared, set())

    def test_wizlab_grant_allowlist_matches_spec(self):
        """SPEC.md §The learner shell overstated `AWS_*`, `GOOGLE_*`, and `OKTA_WF_*` as globs while
        `bin/wizlab-grant` admits named keys (`GOOGLE_REGION` is deliberately excluded because only
        Terraform reads it)."""
        root = pathlib.Path(__file__).resolve().parent.parent
        grant = (root / "bin" / "wizlab-grant").read_text()
        case_block = re.search(r'case "\$k" in\n(.*?)\n\s*\*\)', grant, re.DOTALL).group(1)
        admitted = {p.strip() for ln in case_block.splitlines()
                    for p in ln.split(";;")[0].strip().rstrip(")").split("|") if p.strip()}
        spec = (root / "wizlab" / "SPEC.md").read_text()
        section = re.search(r"### The learner shell\n(.*?)(?=\n## |\Z)", spec, re.DOTALL).group(1)
        documented = set(re.findall(r"`([A-Z][A-Z0-9_*]+)`", section))
        self.assertNotIn("GOOGLE_REGION", admitted)
        self.assertIn("GOOGLE_REGION", documented)
        self.assertEqual(documented - {"GOOGLE_REGION"}, admitted)
        learner = (root / "bin" / "wizlab-learner").read_text()
        pair_rows = {
            m.group(1): set(m.group(2).split("|"))
            for m in re.finditer(r'"([a-z0-9-]+ [a-z0-9-]+)"\)\s*case "\$flag" in ([^)]+)\)', learner)
        }
        spec_rows = {
            m.group(1): set(re.findall(r"--[a-z0-9-]+", m.group(2)))
            for m in re.finditer(r"^\|\s*`([a-z0-9-]+ [a-z0-9-]+)`\s*\|\s*([^|]+)\|", section, re.MULTILINE)
        }
        self.assertEqual(pair_rows, spec_rows)

    def test_every_verb_fits_the_grammar_or_is_excepted(self):
        """SPEC.md §Grammar locks the six verb kinds plus the deliberate exceptions table; a verb outside
        both (e.g. a made-up `count`) fails."""
        root = pathlib.Path(__file__).resolve().parent.parent
        spec = (root / "wizlab" / "SPEC.md").read_text()
        grammar = re.search(r"^## Grammar\n(.*?)(?=\n### |\n## |\Z)", spec, re.MULTILINE | re.DOTALL).group(1)
        verb_table = re.search(r"\| verb \| means \|\n\|[-|]+\|\n((?:\|.*\|\n)+)", grammar).group(1)
        kinds = {m.group(1) for m in re.finditer(r"^\|\s*`?([a-z-]+)`?\s*\|", verb_table, re.MULTILINE)}
        self.assertEqual(kinds, {"inspect", "ensure", "delete", "verify", "reap", "tenant"})
        exc_table = re.search(r"\| pair \|[^\n]*\n\|[-|]+\|\n((?:\|.*\|\n?)+)", grammar).group(1)
        exceptions = {(m.group(1), m.group(2))
                      for m in re.finditer(r"^\|\s*`?([a-z0-9-]+)\s+([a-z0-9-]+)`?\s*\|", exc_table, re.MULTILINE)}
        self.assertEqual({v for _, v in exceptions} & kinds, set())
        self.assertTrue(exceptions.issubset(wz.VERBS))
        def fits(verbs):
            return [nv for nv in verbs if nv[1] not in kinds and nv not in exceptions]
        self.assertEqual(fits(wz.VERBS), [])
        self.assertEqual(fits([*wz.VERBS, ("connector", "count")]), [("connector", "count")])

    def test_every_verb_has_a_floor_row_and_a_noun_section(self):
        """Every noun in VERBS appears in the `## Nouns` header list and has a `- `<noun> ...`` bullet;
        every `(noun, verb)` has a row in the generated `<!-- verb-floors:begin -->` block."""
        root = pathlib.Path(__file__).resolve().parent.parent
        spec = (root / "wizlab" / "SPEC.md").read_text()
        nouns_sec = re.search(r"^## Nouns\n(.*?)(?=\n## |\Z)", spec, re.MULTILINE | re.DOTALL).group(1)
        header_para, _, bullets_body = nouns_sec.partition("\n- ")
        header_nouns = set(re.findall(r"`([a-z0-9-]+)`", header_para))
        verbs_nouns = {n for n, _ in wz.VERBS}
        self.assertEqual(verbs_nouns, header_nouns)
        bullet_heads = [ln.split(" — ", 1)[0] for ln in ("- " + bullets_body).splitlines() if ln.startswith("- ")]
        bullet_nouns = {m.group(1) for hd in bullet_heads for m in re.finditer(r"`([a-z0-9-]+)\s+[a-z|-]+", hd)}
        self.assertEqual(verbs_nouns, bullet_nouns)
        floors_block = re.search(
            r"<!-- verb-floors:begin -->\n\| noun \| verb \| first tag \|\n\|[-|]+\|\n(.*?)\n<!-- verb-floors:end -->",
            spec, re.DOTALL,
        ).group(1)
        floor_rows = [(m.group(1), m.group(2)) for m in re.finditer(
            r"^\|\s*([a-z0-9-]+)\s*\|\s*([a-z0-9-]+)\s*\|\s*(?:v\d+\.\d+\.\d+|vNEXT)\s*\|$",
            floors_block, re.MULTILINE,
        )]
        self.assertEqual(floor_rows, list(wz.VERBS))

    def test_verb_floors_block_matches_git_history(self):
        """`scripts/verb-floors.py --check` verifies SPEC.md's generated block against git tags."""
        root = pathlib.Path(__file__).resolve().parent.parent
        script = root / "scripts" / "verb-floors.py"
        st = wz.subprocess.run([sys.executable, str(script), "--self-test"], capture_output=True, text=True)
        self.assertEqual(st.returncode, 0, st.stderr or st.stdout)
        chk = wz.subprocess.run([sys.executable, str(script), "--check"], capture_output=True, text=True)
        if chk.returncode == 3:
            self.skipTest((chk.stderr or chk.stdout).strip())
        self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)

    def test_verb_shape_all_fits_on_main(self):
        """Every pair in VERBS on main satisfies `scripts/verb-shape.py --all` (46/46)."""
        root = pathlib.Path(__file__).resolve().parent.parent
        script = root / "scripts" / "verb-shape.py"
        st = wz.subprocess.run([sys.executable, str(script), "--self-test"], capture_output=True, text=True)
        self.assertEqual(st.returncode, 0, st.stderr or st.stdout)
        res = wz.subprocess.run([sys.executable, str(script), "--all"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
        self.assertIn(f"{len(wz.VERBS)}/{len(wz.VERBS)} fit (ok)", res.stdout)

    def test_scaffold_verb_passes_shape(self):
        """Scaffolding `widget inspect` into a temp copy passes `verb-shape.py`, `InspectContract`, and the
        three grammar/floor tests in `ExitCodeContract` with its TODOs in place."""
        root = pathlib.Path(__file__).resolve().parent.parent
        scaffold_script = root / "scripts" / "scaffold.py"
        shape_script = root / "scripts" / "verb-shape.py"
        st = wz.subprocess.run([sys.executable, str(scaffold_script), "--self-test"], capture_output=True, text=True)
        self.assertEqual(st.returncode, 0, st.stderr or st.stdout)
        with tempfile.TemporaryDirectory() as tmp:
            ignore = shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", ".ruff_cache")
            for item in root.iterdir():
                if item.name in (".git", "__pycache__", ".pytest_cache", ".ruff_cache"):
                    continue
                dst = pathlib.Path(tmp) / item.name
                if item.is_dir():
                    shutil.copytree(item, dst, ignore=ignore)
                else:
                    shutil.copy2(item, dst)
            sc = wz.subprocess.run(
                [sys.executable, str(scaffold_script), "--repo", tmp, "verb", "widget", "inspect"],
                capture_output=True, text=True,
            )
            self.assertEqual(sc.returncode, 0, sc.stderr or sc.stdout)
            touched = (
                "wizlab/widget.py", "wizlab/__init__.py", "wizlab/cli.py",
                "tests/test_wizlab.py", "wizlab/SPEC.md", "wizlab/reap.py", "measurements.yaml",
            )
            for rel in touched:
                self.assertIn(f"touched: {rel}", sc.stdout)
            self.assertIn("TODO ", sc.stdout)
            self.assertTrue((pathlib.Path(tmp) / "wizlab" / "widget.py").is_file())
            self.assertNotIn("def cmd_widget_inspect", (pathlib.Path(tmp) / "wizlab" / "cli.py").read_text())

            # Two consecutive `ensure` scaffolds succeed and update _SWEEP_TYPES + noun modules cleanly.
            for noun_i in ("widget", "gadget"):
                sc_e = wz.subprocess.run(
                    [sys.executable, str(scaffold_script), "--repo", tmp, "verb", noun_i, "ensure"],
                    capture_output=True, text=True,
                )
                self.assertEqual(sc_e.returncode, 0, sc_e.stderr or sc_e.stdout)
                sh_e = wz.subprocess.run(
                    [sys.executable, str(shape_script), "--repo", tmp, noun_i, "ensure"],
                    capture_output=True, text=True,
                )
                self.assertEqual(sh_e.returncode, 0, sh_e.stderr or sh_e.stdout)

            sh = wz.subprocess.run(
                [sys.executable, str(shape_script), "--repo", tmp, "widget", "inspect"],
                capture_output=True, text=True,
            )
            self.assertEqual(sh.returncode, 0, sh.stderr or sh.stdout)
            suite = wz.subprocess.run(
                [sys.executable, str(pathlib.Path(tmp) / "tests" / "test_wizlab.py"),
                 "InspectContract",
                 "EnsureContract",
                 "ExitCodeContract.test_every_verb_declares_its_flags_and_every_flag_read_is_declared",
                 "ExitCodeContract.test_every_verb_fits_the_grammar_or_is_excepted",
                 "ExitCodeContract.test_every_verb_has_a_floor_row_and_a_noun_section",
                 "ExitCodeContract.test_verb_floors_block_matches_git_history",
                 "ExitCodeContract.test_verb_shape_all_fits_on_main"],
                cwd=tmp, capture_output=True, text=True,
            )
            self.assertEqual(suite.returncode, 0, suite.stderr or suite.stdout)

            # A comment-only `# TODO ... wz.cmd_widget_rotate` stub must fail verb-shape.py.
            sc_rot = wz.subprocess.run(
                [sys.executable, str(scaffold_script), "--repo", tmp, "verb", "widget", "rotate",
                 "--exception", "rotates widget secret"],
                capture_output=True, text=True,
            )
            self.assertEqual(sc_rot.returncode, 0, sc_rot.stderr or sc_rot.stdout)
            sh_rot = wz.subprocess.run(
                [sys.executable, str(shape_script), "--repo", tmp, "widget", "rotate"],
                capture_output=True, text=True,
            )
            self.assertEqual(sh_rot.returncode, 1)
            self.assertIn("_".join(("cmd", "widget", "rotate")), sh_rot.stderr)

    def test_check_collapses_every_failure_to_1_and_names_the_real_code(self):
        err = io.StringIO()
        with mock.patch.dict(wz.VERBS, {("session", "verify"): lambda argv: wz.die(3, "no tenant")}), \
             mock.patch.object(wz.sys, "argv", ["wizlab", "--check", "session", "verify"]), \
             contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            wz.main()
        self.assertEqual(cm.exception.code, 1)
        self.assertIn("no tenant", err.getvalue())
        self.assertIn("exit 3", err.getvalue())
        with mock.patch.dict(wz.VERBS, {("session", "verify"): lambda argv: sys.exit(1)}), \
             mock.patch.object(wz.sys, "argv", ["wizlab", "--check", "session", "verify"]), \
             self.assertRaises(SystemExit) as cm:
            wz.main()
        self.assertEqual(cm.exception.code, 1)
        with mock.patch.dict(wz.VERBS, {("session", "verify"): lambda argv: None}), \
             mock.patch.object(wz.sys, "argv", ["wizlab", "--check", "session", "verify"]):
            self.assertIsNone(wz.main())

    def test_main_exits_0_when_the_handler_returns(self):
        with mock.patch.dict(wz.VERBS, {("session", "verify"): lambda argv: None}), \
             mock.patch.object(wz.sys, "argv", ["wizlab", "session", "verify"]):
            self.assertIsNone(wz.main())

    def test_one_token_serves_every_call_in_a_process(self):
        # session verify used to mint twice back to back; the cache holds until a minute before `exp`.
        wiz = FakeWiz(connectors={"totalCount": 0})
        self.assertEqual(exit_code(wz.cmd_session_verify, [], wiz=wiz), 0)
        self.assertEqual(wiz.mints, 1)
        self.assertGreaterEqual(len(wiz.calls), 1)

    def test_a_token_that_is_not_a_jwt_is_environment_3(self):
        # IndexError/KeyError/TypeError out of _claims used to reach main()'s catch-all as `internal error` 2.
        non_dict_jwt = f"h.{base64.urlsafe_b64encode(b'[]').rstrip(b'=').decode()}.s"
        for tok in ["opaque", "h.!!!.s", _jwt(tid="t"), non_dict_jwt, 123]:
            with self.subTest(tok=tok), \
                 mock.patch.object(_owner("_post"), "_post", return_value={"access_token": tok}), \
                 mock.patch.dict(wz.os.environ, FakeWiz.ENV, clear=True), exits() as cm:
                wz._TOKENS.clear()
                wz.token_and_dc()
            self.assertEqual(cm.code, 3)

    def test_an_expiring_token_is_reminted(self):
        wiz, clock = FakeWiz(), {"t": 1000.0}
        with mock.patch.object(_owner("_post"), "_post", wiz), \
             mock.patch.dict(wz.os.environ, FakeWiz.ENV, clear=True), \
             mock.patch.object(wz.time, "time", lambda: clock["t"]):
            wz._TOKENS.clear()
            wz.token_and_dc()
            wz.token_and_dc()
            self.assertEqual(wiz.mints, 1)
            clock["t"] += 3600 - 30  # inside the minute before exp
            wz.token_and_dc()
        self.assertEqual(wiz.mints, 2)
        wz._TOKENS.clear()

    def test_null_token_exp_claim_coerces_to_zero_without_crashing_cache_check(self):
        post = mock.MagicMock(return_value={"access_token": _jwt(dc="dc", tid="t", exp=None)})
        with mock.patch.object(_owner("_post"), "_post", post), \
             mock.patch.dict(wz.os.environ, FakeWiz.ENV, clear=True):
            wz._TOKENS.clear()
            self.assertEqual(wz.token_and_dc(), ("h.eyJkYyI6ICJkYyIsICJ0aWQiOiAidCIsICJleHAiOiBudWxsfQ.s", "dc", "t"))
            self.assertEqual(wz.token_and_dc()[1:], ("dc", "t"))
        self.assertEqual(post.call_count, 2)
        wz._TOKENS.clear()


class RoleInspectGrading(unittest.TestCase):
    DELEGATOR = "arn:aws:iam::851725410668:role/prod-us100-AssumeRoleDelegator"
    TID = "6ca852a0-af83-4f2d-9da9-f2f3bd1d23a3"

    def _run(self, aws_proc, delegator=DELEGATOR, tid=TID, argv=()):
        with mock.patch.object(_owner("_aws"), "_aws", return_value=aws_proc), \
             mock.patch.object(_owner("_wiz_delegator"), "_wiz_delegator", return_value=(delegator, tid)), \
             exits() as cm:
            call(wz.cmd_role_inspect, list(argv))
        return cm.code

    def test_valid_trust_exit_0(self):
        role = {"Role": {"AssumeRolePolicyDocument": _trust(self.DELEGATOR, self.TID)}}
        self.assertEqual(self._run(_proc(0, json.dumps(role))), 0)

    def test_empty_delegator_or_tid_exit_3_and_delegator_re_is_anchored(self):
        role = {"Role": {"AssumeRolePolicyDocument": _trust(self.DELEGATOR, self.TID)}}
        self.assertEqual(self._run(_proc(0, json.dumps(role)), delegator=""), 3)
        self.assertEqual(self._run(_proc(0, json.dumps(role)), tid=""), 3)
        self.assertTrue(wz._trusts_delegator({"Principal": {"AWS": self.DELEGATOR}}, ""))
        self.assertFalse(wz._trusts_delegator({"Principal": {"AWS": f"not-arn/{self.DELEGATOR}"}}, ""))
        self.assertFalse(wz._trusts_delegator({"Principal": {"AWS": f"{self.DELEGATOR}-extra"}}, ""))

    def test_wrong_external_id_exit_1(self):
        role = {"Role": {"AssumeRolePolicyDocument": _trust(self.DELEGATOR, "WRONG-ID")}}
        self.assertEqual(self._run(_proc(0, json.dumps(role))), 1)

    def test_missing_role_exit_1(self):
        self.assertEqual(self._run(_proc(1, "", "NoSuchEntity: not found")), 1)

    def test_missing_creds_exit_3_not_1(self):
        # Anything but NoSuchEntity is environment: "no credentials" must never grade as
        # "learner wrong".
        self.assertEqual(self._run(_proc(255, "", "Unable to locate credentials")), 3)
        self.assertEqual(self._run(_proc(255, "", "ExpiredToken: token is expired")), 3)

    def test_a_cli_answer_that_is_not_json_is_environment_3_on_every_cloud(self):
        """A CLI that exits 0 and prints a prompt or an update notice instead of JSON hit json.loads raw
        and left main() as 2 "internal error"; it is the CLI's state, 3, like a non-zero exit."""
        rows = [("aws", "_aws", [], {}),
                ("gcp", "_gcp", ["--cloud", "gcp", "--account-id", "wiz-lab-42"], {}),
                ("azure", "_az", ["--cloud", "azure", "--account-id", AzureRoleInspect.SUB, "--role-name", "R"],
                 {"WIZ_TBCMP_AZURE_APP_OBJECT_ID": AzureRoleInspect.OID})]
        for cloud, binary, argv, env in rows:
            with self.subTest(cloud=cloud), \
                 mock.patch.object(_owner(binary), binary, return_value=_proc(0, "Updates are available", "")), \
                 mock.patch.object(_owner("_wiz_delegator"), "_wiz_delegator",
                                   return_value=(self.DELEGATOR, self.TID)), \
                 mock.patch.object(_owner("_wiz_gcp_sa"), "_wiz_gcp_sa", return_value="sa@p.iam.gserviceaccount.com"), \
                 mock.patch.dict(wz.os.environ, env, clear=True), exits() as cm:
                call(wz.cmd_role_inspect, argv)
                self.assertEqual(cm.code, 3)

    @staticmethod
    def _stmt(principal, external_id):
        return {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": external_id}}}

    def _multi(self, *statements):
        role = {"Role": {"AssumeRolePolicyDocument": {"Statement": list(statements)}}}
        return self._run(_proc(0, json.dumps(role)))

    def test_a_split_principal_and_external_id_do_not_combine(self):
        # AWS evaluates a statement as a unit: the delegator under a wrong external id, plus the right
        # external id for someone else, authorizes nobody — and used to grade 0.
        self.assertEqual(self._multi(self._stmt(self.DELEGATOR, "WRONG-ID"),
                                     self._stmt("arn:aws:iam::222222222222:role/Other", self.TID)), 1)

    def test_one_fully_correct_statement_among_others_is_valid(self):
        self.assertEqual(self._multi(self._stmt("arn:aws:iam::222222222222:role/Other", "OTHER-ID"),
                                     self._stmt(self.DELEGATOR, self.TID)), 0)

    def test_the_delegators_own_statement_must_carry_the_condition(self):
        unconditioned = {"Effect": "Allow", "Principal": {"AWS": self.DELEGATOR}, "Action": "sts:AssumeRole"}
        self.assertEqual(self._multi(unconditioned, self._stmt("arn:aws:iam::2:role/O", self.TID)), 1)

    def test_trusts_service_grades_the_service_principal_alone(self):
        # --trusts-service grades a role Wiz hands to an AWS service, which the delegator never
        # assumes: the delegator+externalId assertion would fail every correct one. An AWS principal
        # must not satisfy it either — EKS still cannot assume the role.
        for principal, effect, want in [
            ({"Service": "eks.amazonaws.com"}, "Allow", 0),
            ({"Service": ["ec2.amazonaws.com", "eks.amazonaws.com"]}, "Allow", 0),
            ({"Service": "ec2.amazonaws.com"}, "Allow", 1),          # the lab's seeded break
            ({"Service": "eks.amazonaws.com"}, "Deny", 1),
            ({"AWS": self.DELEGATOR}, "Allow", 1),
        ]:
            with self.subTest(principal=principal, effect=effect):
                stmt = {"Effect": effect, "Principal": principal, "Action": "sts:AssumeRole"}
                role = {"Role": {"AssumeRolePolicyDocument": {"Statement": [stmt]}}}
                self.assertEqual(self._run(_proc(0, json.dumps(role)),
                                           argv=["--trusts-service", "eks.amazonaws.com"]), want)


class K8sConnectorGrading(unittest.TestCase):
    """`k8sconnector` on the CLI side of the join. The ARN comes from describe-cluster, never from a graph
    entity: in the graded state (no connector) the KUBERNETES_CLUSTER entity does not exist, so a verb that
    resolved the id through the graph would read every broken cluster as "absent" and grade nothing. The
    token path (update-kubeconfig, then kubectl create token) is the fourth CLI; a failure there is 3."""

    ARN = InspectContract.CLUSTER_ARN
    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "x", "AWS_DEFAULT_REGION": "us-east-1",
                            "AWS_ACCOUNT_ID": "1" * 12}
    CLUSTER: typing.ClassVar = {"cluster": {"name": "lab-x", "arn": ARN, "endpoint": "https://eks.example",
                                            "certificateAuthority": {"data": "Q0E="}}}

    def _cli(self, describe=None, token=None):
        describe = _proc(0, json.dumps(self.CLUSTER)) if describe is None else describe
        token = _proc(0, "tok\n") if token is None else token

        def fake(binary, *a):
            if binary == "aws" and a[:2] == ("eks", "describe-cluster"):
                return describe
            if binary == "aws" and a[:2] == ("eks", "update-kubeconfig"):
                return _proc(0, "")
            if binary == "kubectl":
                return token
            raise AssertionError(f"unexpected CLI call {binary} {a}")
        return fake

    def _run(self, verb, argv, fields, **kw):
        wiz = FakeWiz(**fields)
        return exit_code(wz.VERBS[verb], argv, wiz=wiz, env=self.ENV, _cli=kw.pop("cli", self._cli()), **kw), wiz

    def test_the_cluster_name_resolves_to_its_arn_and_absent_creates_with_the_token(self):
        fields = {"connectors": _conn(), "createConnector": {"connector": InspectContract.K8S}}
        code, wiz = self._run(("k8sconnector", "ensure"), ["--cluster", "lab-x"], fields)
        self.assertEqual((code, _mutations(wiz)), (0, ["createConnector"]))
        self.assertEqual(wiz.sent("connectors")[0]["ids"], [self.ARN])
        auth = wiz.sent("createConnector")[0]["input"]["authParams"]
        self.assertEqual((auth["clusterExternalID"], auth["authProviderConfig"]["serviceAccountToken"]),
                         (self.ARN, "tok"))
        self.assertEqual(wiz.sent("createConnector")[0]["input"]["type"], "eks")

    def test_present_matching_mutates_nothing_and_a_differing_enabled_is_patched(self):
        present = {"connectors": _conn(InspectContract.K8S)}
        code, wiz = self._run(("k8sconnector", "ensure"), ["--cluster", "lab-x"], present)
        self.assertEqual((code, _mutations(wiz)), (0, []))
        code, wiz = self._run(("k8sconnector", "ensure"), ["--cluster", "lab-x", "--enabled", "false"],
                              {**present, "updateConnector": {"connector": dict(InspectContract.K8S, enabled=False,
                                                                                status="DISABLED")}})
        self.assertEqual((code, _mutations(wiz)), (0, ["updateConnector"]))
        self.assertEqual(wiz.sent("updateConnector")[0]["input"]["patch"], {"enabled": False})

    def test_a_missing_cluster_is_learner_state_1_and_a_cli_fault_is_3(self):
        gone = _proc(254, "", "An error occurred (ResourceNotFoundException) when calling DescribeCluster")
        code, wiz = self._run(("k8sconnector", "inspect"), ["--cluster", "lab-x"], {}, cli=self._cli(describe=gone))
        self.assertEqual((code, wiz.calls), (1, []))
        creds = _proc(255, "", "Unable to locate credentials")
        code, _ = self._run(("k8sconnector", "inspect"), ["--cluster", "lab-x"], {}, cli=self._cli(describe=creds))
        self.assertEqual(code, 3)
        no_token = _proc(1, "", "error: serviceaccounts \"wiz-connector\" not found")
        code, wiz = self._run(("k8sconnector", "ensure"), ["--cluster", "lab-x"],
                              {"connectors": _conn(), "createConnector": {"connector": InspectContract.K8S}},
                              cli=self._cli(token=no_token))
        self.assertEqual((code, _mutations(wiz)), (3, []))
        # delete on a vanished cluster synthesizes the ARN from AWS_DEFAULT_REGION / AWS_ACCOUNT_ID.
        code, wiz = self._run(("k8sconnector", "delete"), ["--cluster", "lab-x"],
                              {"connectors": _conn(InspectContract.K8S)}, cli=self._cli(describe=gone))
        self.assertEqual((code, _mutations(wiz), wiz.sent("connectors")[0]["ids"]),
                         (0, ["deleteConnector"], [self.ARN]))
        code, wiz = self._run(("k8sconnector", "delete"), ["--cluster", "lab-x"],
                              {"connectors": _conn()}, cli=self._cli(describe=gone))
        self.assertEqual((code, _mutations(wiz), wiz.sent("connectors")[0]["ids"]), (0, [], [self.ARN]))

    def test_ensure_and_inspect_prefer_a_connected_connector_over_a_stale_first_node(self):
        stale = dict(InspectContract.K8S, id="k-stale", enabled=False, status="DISABLED")
        live = dict(InspectContract.K8S, id="k-live", enabled=True, status="CONNECTED")
        both = {"connectors": _conn(stale, live)}
        code, _ = self._run(("k8sconnector", "inspect"), ["--cluster-arn", self.ARN, "--require", "connected"], both)
        self.assertEqual(code, 0)
        code, wiz = self._run(("k8sconnector", "ensure"), ["--cluster-arn", self.ARN], both)
        self.assertEqual((code, _mutations(wiz)), (0, []))

    def test_ensure_refuses_foreign_connector_and_prefers_stem_owned(self):
        foreign = dict(InspectContract.K8S, id="k-other", name="lab-other-k8s", enabled=True, status="CONNECTED")
        for enabled in ("false", "true"):
            code, wiz = self._run(("k8sconnector", "ensure"),
                                  ["--cluster-arn", self.ARN, "--enabled", enabled],
                                  {"connectors": _conn(foreign)})
            self.assertEqual((code, _mutations(wiz)), (3, []))
        mine = dict(InspectContract.K8S, id="k-mine", name="lab-x-k8s", enabled=True, status="DISABLED")
        patched = dict(mine, enabled=False, status="DISABLED")
        code, wiz = self._run(("k8sconnector", "ensure"),
                              ["--cluster-arn", self.ARN, "--enabled", "false"],
                              {"connectors": _conn(foreign, mine), "updateConnector": {"connector": patched}})
        self.assertEqual((code, _mutations(wiz)), (0, ["updateConnector"]))
        self.assertEqual(wiz.sent("updateConnector")[0]["input"], {"id": "k-mine", "patch": {"enabled": False}})

    def test_require_reads_status(self):
        for status, require, want in (("CONNECTED", "connected", 0), ("INITIAL_SCANNING", "connected", 1),
                                      ("INITIAL_SCANNING", "exists", 0), ("DISABLED", "disabled", 0),
                                      ("CONNECTED", "disabled", 1)):
            with self.subTest(status=status, require=require):
                node = dict(InspectContract.K8S, status=status)
                code, _ = self._run(("k8sconnector", "inspect"), ["--cluster-arn", self.ARN, "--require", require],
                                    {"connectors": _conn(node)})
                self.assertEqual(code, want)

    def test_container_inspect_sends_the_traversal_and_never_the_dead_filters(self):
        wiz = FakeWiz(graphSearch={"totalCount": 1})
        exit_code(wz.cmd_container_inspect,
                  ["--account-id", "111111111111", "--image-contains", "lab-x", "--require-image"], wiz=wiz)
        q = wiz.sent("graphSearch")[0]["q"]
        self.assertEqual(q["type"], ["CONTAINER"])
        self.assertEqual(q["where"], {"subscriptionExternalId": {"EQUALS": ["111111111111"]},
                                      "image": {"CONTAINS": ["lab-x"]}})
        rel = q["relationships"][0]
        self.assertEqual((rel["type"], rel["with"]["type"], "optional" in rel),
                         ([{"type": "INSTANCE_OF"}], ["CONTAINER_IMAGE"], False))
        for dead in ("cloudPlatform", "sourceProvider"):
            self.assertNotIn(dead, json.dumps(q))
        wiz = FakeWiz(graphSearch={"totalCount": 1})
        exit_code(wz.cmd_container_inspect, ["--account-id", "111111111111"], wiz=wiz)
        self.assertTrue(wiz.sent("graphSearch")[0]["q"]["relationships"][0]["optional"])


class Naming(unittest.TestCase):
    def test_stem_is_session_scoped(self):
        self.assertEqual(wz._lab_stem("abc123"), "lab-abc123")

    def test_session_id_from_flag_then_env(self):
        self.assertEqual(wz._session_id(wz.parse(("user", "delete"), ["--session", "flagid"])), "flagid")
        with mock.patch.dict(wz.os.environ, {"INSTRUQT_SESSION_ID": "envid"}, clear=False):
            self.assertEqual(wz._session_id(wz.parse(("user", "delete"), [])), "envid")

    def test_session_id_missing_is_invocation_error(self):
        with mock.patch.dict(wz.os.environ, {}, clear=True), exits() as cm:
            wz._session_id(wz.parse(("user", "delete"), []))
        self.assertEqual(cm.code, 2)

    def test_tenant_keyed_env_wins_over_the_tenant_less_name(self):
        env = {"WIZ_TENANT": "T2", "WIZ_T2_CLIENT_ID": "keyed", "WIZ_CLIENT_ID": "plain"}
        with mock.patch.dict(wz.os.environ, env, clear=True):
            self.assertEqual(wz._tenant_env("CLIENT_ID"), "keyed")
        with mock.patch.dict(wz.os.environ, {"WIZ_CLIENT_ID": "plain"}, clear=True):
            self.assertEqual((wz._tenant(), wz._tenant_env("CLIENT_ID")), (wz._DEFAULT_TENANT, "plain"))

    def test_default_names_hang_off_the_session_stem(self):
        for argv, want in ((["--session", "s1"], "lab-s1-cli"), (["--session", "s1", "--name", "mine"], "mine")):
            self.assertEqual(wz._named(wz.parse(("sensor", "delete"), argv), "-cli"), want)

    def test_user_email_keyed_on_session(self):
        args = wz.parse(("user", "reap"), ["--session", "s1"])
        self.assertEqual(wz._lab_user_email(args), "lab-s1@wizlabs.cloudseclabs.io")

    def test_empty_tenant_and_session_prefix_env_vars_fall_back_to_defaults(self):
        env_empty = {"WIZ_TENANT": "", "WIZ_TBCMP_CLIENT_ID": "tbcmp-cid", "WIZ__CLIENT_ID": "broken",
                     "WIZLAB_SESSION_PREFIX": ""}
        with mock.patch.dict(wz.os.environ, env_empty, clear=True):
            self.assertEqual(wz._tenant(), wz._DEFAULT_TENANT)
            self.assertEqual(wz._tenant_env("CLIENT_ID"), "tbcmp-cid")
            self.assertEqual(wz._session_prefix(), "lab")
            self.assertEqual(wz._lab_stem("s1"), "lab-s1")
            self.assertTrue(wz._foreign({"name": "lab-other-connector"}, "lab-s1"))
            self.assertFalse(wz._foreign({"name": "lab-s1-connector"}, "lab-s1"))
        with mock.patch.dict(wz.os.environ, {"WIZLAB_SESSION_PREFIX": "dev"}, clear=True):
            self.assertEqual(wz._lab_stem("s1"), "dev-s1")
            self.assertTrue(wz._foreign({"name": "dev-other-connector"}, "dev-s1"))


class ConnectorAndReaperSafety(unittest.TestCase):
    def _api(self, find_nodes, bytype_nodes=None):
        def side(query, variables):
            if query == wz.FIND:
                return {"connectors": {"nodes": find_nodes}}, "tid"
            if query == wz.BY_TYPE:  # no pageInfo => a single, complete page
                return {"connectors": {"nodes": bytype_nodes or []}}, "tid"
            return {}, "tid"
        return side

    def test_find_connector_ranks_active_before_stale(self):
        nodes = [
            {"id": "e", "enabled": True, "status": "ERROR", "type": {"id": "aws"}, "config": {}},
            {"id": "c", "enabled": True, "status": "CONNECTED", "type": {"id": "aws"}, "config": {}},
        ]
        with fake_api(self._api(nodes)):
            self.assertEqual(wz.find_connector("111111111111")[0]["status"], "CONNECTED")

    def test_find_connector_by_type_fallback_when_no_parent(self):
        find = [{"id": "builtin", "type": {"id": "self-hosted"}, "config": {}}]  # no aws parent yet
        bytype = [{"id": "a", "enabled": True, "status": "CONNECTED", "type": {"id": "aws"},
                   "config": {"customerRoleARN": "arn:aws:iam::111111111111:role/WizAccess-Role"}}]
        with fake_api(self._api(find, bytype)):
            self.assertEqual([n["id"] for n in wz.find_connector("111111111111")], ["a"])

    def test_recycled_account_foreign_connector_is_deleted_by_ensure_and_ignored_by_inspect(self):
        """A recycled lease account carrying a previous session's `lab-<other>` connector (or a connector
        bound to `lab-<other>`'s Outpost) must be evicted by `ensure` before converging, and ignored by
        `inspect` so it neither grades a fresh check as passed nor shadows this session's connector."""
        env = {"INSTRUQT_SESSION_ID": "x"}
        acct, sub = "111111111111", AzureConnector.SUB
        foreign_aws = {**InspectContract.CONNECTOR, "id": "old", "name": "lab-old-connector"}
        foreign_outpost = {**InspectContract.CONNECTOR, "id": "old-o", "name": "custom-conn",
                           "outpost": {"id": "o-old", "name": "lab-old"}}
        foreign_gcp = {"id": "old-g", "name": "lab-old-connector", "enabled": True, "status": "CONNECTED",
                       "type": {"id": "gcp"}, "config": {"projectId": "wiz-lab-42"}}
        foreign_az = {"id": "old-z", "name": "lab-old-connector", "enabled": True, "status": "CONNECTED",
                      "type": {"id": "azure"}, "config": {"subscriptionId": sub}}
        for argv, node, created in (
            (["--account-id", acct], foreign_aws, InspectContract.CONNECTOR),
            (["--account-id", acct], foreign_outpost, InspectContract.CONNECTOR),
            (["--cloud", "gcp", "--account-id", "wiz-lab-42"], foreign_gcp,
             {**foreign_gcp, "id": "new-g", "name": "lab-x-connector"}),
            (["--cloud", "azure", "--account-id", sub, "--tenant-id", "dir-1"], foreign_az,
             {**foreign_az, "id": "new-z", "name": "lab-x-connector"}),
        ):
            with self.subTest(argv=argv, foreign=node["id"]):
                wiz = FakeWiz(connectors=_conn(node), deleteConnector={"_stub": None},
                              createConnector={"connector": created})
                code = exit_code(wz.cmd_connector_ensure, argv, wiz=wiz, env=env)
                self.assertEqual((code, _mutations(wiz)), (0, ["deleteConnector", "createConnector"]))
                self.assertEqual(wiz.sent("deleteConnector"), [{"id": node["id"]}])
                self.assertEqual(wiz.sent("createConnector")[0]["input"]["name"], "lab-x-connector")
        # inspect ignores a foreign CONNECTED connector when alone, and grades this session's when both exist.
        wiz_only_foreign = FakeWiz(connectors=_conn(foreign_aws))
        self.assertEqual(exit_code(wz.cmd_connector_inspect, ["--account-id", acct],
                                   wiz=wiz_only_foreign, env=env), 1)
        mine_scanning = {**InspectContract.CONNECTOR, "id": "mine", "status": "INITIAL_SCANNING"}
        wiz_both = FakeWiz(connectors=_conn(foreign_aws, mine_scanning))
        self.assertEqual(exit_code(wz.cmd_connector_inspect, ["--account-id", acct, "--require", "exists"],
                                   wiz=wiz_both, env=env), 0)
        self.assertEqual(exit_code(wz.cmd_connector_inspect, ["--account-id", acct, "--require", "healthy"],
                                   wiz=wiz_both, env=env), 1)
        # delete remains unfiltered so a reaper removes every connector on the account.
        wiz_del = FakeWiz(connectors=_conn(foreign_aws), deleteConnector={"_stub": None})
        self.assertEqual(exit_code(wz.cmd_connector_delete, ["--account-id", acct],
                                   wiz=wiz_del, env=env), 0)
        self.assertEqual(wiz_del.sent("deleteConnector"), [{"id": "old"}])

    def test_foreign_connector_matches_stem_on_delimiter(self):
        """`lab-1` must not treat `lab-10-connector` or Outpost `lab-10` as its own, and `lab-10` must
        treat `lab-1-connector` as foreign."""
        acct = "111111111111"
        conn_1 = {**InspectContract.CONNECTOR, "id": "c1", "name": "lab-1-connector",
                  "outpost": {"id": "o1", "name": "lab-1"}}
        conn_1_suffixed_outpost = {**conn_1, "outpost": {"id": "o1s", "name": "lab-1-outpost"}}
        conn_10 = {**InspectContract.CONNECTOR, "id": "c10", "name": "lab-10-connector",
                   "outpost": {"id": "o10", "name": "lab-10"}}
        conn_1_on_outpost_10 = {**conn_1, "outpost": {"id": "o10", "name": "lab-10"}}
        self.assertFalse(wz._foreign(conn_1, "lab-1"))
        self.assertTrue(wz._stem_owned(conn_1, "lab-1"))
        self.assertFalse(wz._foreign(conn_1_suffixed_outpost, "lab-1"))
        self.assertTrue(wz._foreign(conn_10, "lab-1"))
        self.assertFalse(wz._stem_owned(conn_10, "lab-1"))
        self.assertTrue(wz._foreign(conn_1_on_outpost_10, "lab-1"))
        self.assertTrue(wz._foreign(conn_1, "lab-10"))
        self.assertFalse(wz._foreign(conn_10, "lab-10"))
        self.assertTrue(wz._stem_owned(conn_10, "lab-10"))
        self.assertEqual(exit_code(wz.cmd_connector_inspect, ["--account-id", acct],
                                   wiz=FakeWiz(connectors=_conn(conn_10)),
                                   env={"INSTRUQT_SESSION_ID": "1"}), 1)

    HANDLER: typing.ClassVar = {"list": "reports", "filter": "search", "delete": "deleteReport",
                                "soft": False, "deleter": None}

    def test_reap_one_leaves_non_stem_duplicates_unknown_and_deletes_stem_duplicates(self):
        # Non-stem duplicates are left in place as UNKNOWN (never deleted, never blocking user reap);
        # stem-owned duplicates all belong to this session and are deleted individually by id.
        with mock.patch.object(_owner("_reap_handler"), "_reap_handler", return_value=self.HANDLER), \
             mock.patch.object(_owner("_reap_find"), "_reap_find", return_value=(["r1", "r2"], None)), \
             mock.patch.object(_owner("_reap_delete"), "_reap_delete") as dele:
            outcome, review = wz._reap_one("tok", "dc", "CreateReport", "labuser738878 report", True, "lab-s1")
        self.assertEqual(outcome, wz.UNKNOWN)
        self.assertIn("REVIEW audit-only Report 'labuser738878 report' (2 matches): not stem-owned", review)
        dele.assert_not_called()

        live = ["id1", "id2"]

        def fake_gql(_tok, _dc, _doc, variables):
            live.remove(variables["id"])
            return {}, []

        with mock.patch.object(_owner("_reap_handler"), "_reap_handler", return_value=self.HANDLER), \
             mock.patch.object(_owner("_reap_find"), "_reap_find", side_effect=lambda *_a: (list(live), None)), \
             mock.patch.object(_owner("_gql"), "_gql", side_effect=fake_gql), \
             contextlib.redirect_stdout(io.StringIO()):
            outcome, review = wz._reap_one("tok", "dc", "CreateReport", "lab-s1-r", True, "lab-s1")
        self.assertEqual((outcome, review, live), (wz.REMOVED, None, []))

        with mock.patch.object(_owner("_reap_handler"), "_reap_handler", return_value=self.HANDLER), \
             mock.patch.object(_owner("_reap_find"), "_reap_find", return_value=(["id1", "id2"], None)), \
             mock.patch.object(_owner("_reap_delete"), "_reap_delete",
                               side_effect=[(wz.REMOVED, None), (wz.FAILED, "denied")]), \
             contextlib.redirect_stdout(io.StringIO()):
            outcome, review = wz._reap_one("tok", "dc", "CreateReport", "lab-s1-r", True, "lab-s1")
        self.assertEqual(outcome, wz.FAILED)
        self.assertIn("denied", review)

    def test_reap_one_accepts_unique_labuser_prefix_and_rejects_other_non_stem(self):
        """External tracks log in as lab-<sid>@ and name objects labuser<6 digits> with `-`, `_`, ` `,
        or end; only a unique match deletes, preventing deletion of ad-hoc names or 6-digit collisions."""
        cases = [
            ("labuser123456", ["r1"], wz.REMOVED),
            ("labuser123456-aws", ["r1"], wz.REMOVED),
            ("labuser123456_cli", ["r1"], wz.REMOVED),
            ("labuser123456 report", ["r1"], wz.REMOVED),
            ("labuser123456-aws", ["r1", "r2"], wz.UNKNOWN),
            ("labuser12345-aws", ["r1"], wz.UNKNOWN),
            ("labuser1234567-aws", ["r1"], wz.UNKNOWN),
            ("labuser123456extra", ["r1"], wz.UNKNOWN),
            ("test1219", ["r1"], wz.UNKNOWN),
        ]
        for name, ids, expected in cases:
            with self.subTest(name=name, count=len(ids)), \
                 mock.patch.object(_owner("_reap_handler"), "_reap_handler", return_value=self.HANDLER), \
                 mock.patch.object(_owner("_reap_find"), "_reap_find", return_value=(ids, None)), \
                 mock.patch.object(_owner("_reap_delete"), "_reap_delete", return_value=(wz.REMOVED, None)) as dele, \
                 contextlib.redirect_stdout(io.StringIO()):
                outcome, review = wz._reap_one("tok", "dc", "CreateReport", name, True, "lab-s1")
            self.assertEqual(outcome, expected)
            if expected == wz.REMOVED:
                dele.assert_called_once_with("tok", "dc", self.HANDLER, "r1", name)
                self.assertIsNone(review)
            else:
                dele.assert_not_called()
                self.assertIn("not stem-owned", review)

    def test_reap_overrides_cover_service_account_v2_and_cicd_scan_policy(self):
        """`CreateServiceAccountV2` writes a standard ServiceAccount (no `*V2` list/delete fields), and
        `cicdScanPolicies` uses lowercase `cicd` with `deleteCICDScanPolicy` returning `{ id }`."""
        sa_v2 = wz._reap_handler("ServiceAccountV2")
        self.assertEqual((sa_v2["list"], sa_v2["filter"], sa_v2["delete"], sa_v2["soft"]),
                         ("serviceAccounts", "name", "deleteServiceAccount", True))
        self.assertIs(sa_v2["deleter"], wz._reap_service_account)

        pol = wz._reap_handler("CICDScanPolicy")
        self.assertEqual((pol["list"], pol["filter"], pol["delete"], pol["delete_select"]),
                         ("cicdScanPolicies", "names", "deleteCICDScanPolicy", "id"))

        live = ["p1"]
        sent = []

        def fake_gql(_tok, _dc, doc, variables=None):
            sent.append((doc, variables))
            if "deleteCICDScanPolicy" in doc:
                live.remove(variables["id"])
                return {"deleteCICDScanPolicy": {"id": variables["id"]}}, []
            nodes = [{"id": i, "name": "lab-s1-pol"} for i in live]
            return {"cicdScanPolicies": {"nodes": nodes, "pageInfo": {"hasNextPage": False}}}, []

        with mock.patch.object(_owner("_gql"), "_gql", side_effect=fake_gql), \
             contextlib.redirect_stdout(io.StringIO()):
            outcome, review = wz._reap_one("tok", "dc", "CreateCICDScanPolicy", "lab-s1-pol", True, "lab-s1")
        self.assertEqual((outcome, review, live), (wz.REMOVED, None, []))
        self.assertTrue(any("deleteCICDScanPolicy(input: { id: $id }) { id }" in d for d, _ in sent))

    def test_reap_one_treats_an_already_gone_resource_as_absent(self):
        # The reap window overlaps by design, so a second pass over a reaped session finds the audit
        # Create with no resource behind it. That must not need review, and must not keep the user.
        with mock.patch.object(_owner("_reap_handler"), "_reap_handler", return_value=self.HANDLER), \
             mock.patch.object(_owner("_reap_find"), "_reap_find", return_value=([], None)):
            self.assertEqual(wz._reap_one("tok", "dc", "CreateReport", "lab-s1-r", True), (wz.ABSENT, None))

    def test_an_unhandled_type_is_unknown_and_does_not_block(self):
        # Handler coverage is partial by construction: the generic plural+search handler misses most
        # create types, so blocking a schema miss would fail every reap and retain every user; a
        # non-schema lookup error on a handled type is FAILED so the session is retried.
        for schema_err in ("no such field", "no such list field", 'Cannot query field "widgets" on type "Query".'):
            with mock.patch.object(_owner("_reap_handler"), "_reap_handler", return_value=self.HANDLER), \
                 mock.patch.object(_owner("_reap_find"), "_reap_find", return_value=(None, schema_err)):
                outcome, review = wz._reap_one("tok", "dc", "CreateWidget", "lab-s1-w", True)
            self.assertEqual(outcome, wz.UNKNOWN)
            self.assertIn("no handler", review)
            self.assertEqual(wz._reap_exit(wz.Counter({wz.UNKNOWN: 1})), 0)
        with mock.patch.object(_owner("_reap_handler"), "_reap_handler", return_value=self.HANDLER), \
             mock.patch.object(_owner("_reap_find"), "_reap_find", return_value=(None, "Internal server error")):
            outcome, review = wz._reap_one("tok", "dc", "CreateReport", "lab-s1-r", True)
        self.assertEqual(outcome, wz.FAILED)
        self.assertIn("Internal server error", review)
        self.assertNotIn("no handler", review)
        self.assertEqual(wz._reap_exit(wz.Counter({wz.FAILED: 1})), 3)

    def test_an_audit_entry_with_no_name_is_unknown(self):
        outcome, review = wz._reap_one("tok", "dc", "CreateWidget", None, True)
        self.assertEqual(outcome, wz.UNKNOWN)
        self.assertIn("no name in input", review)

    # The Wiz type each `ensure` leaves on the session stem, or None with the reason the sweep need not
    # reach it. A verb shipped without a row fails; a type the sweep lacks fails. The CLI deployment's
    # account and the integration's account are ServiceAccount records the override routes to their owner.
    FOOTPRINT: typing.ClassVar = {
        ("connector", "ensure"): "Connector",
        ("k8sconnector", "ensure"): "Connector",
        ("sensor", "ensure"): "ServiceAccount",
        ("apiaccount", "ensure"): "ServiceAccount",
        ("serviceaccount", "ensure"): "ServiceAccount",
        ("mcp", "ensure"): "Integration",
        ("workflow", "ensure"): "AutomationWorkflow",
        ("outpost", "ensure"): "Outpost",
        ("workflow-run", "ensure"): None,   # a test run, not a resource
        ("code-scan", "ensure"): None,      # CICDScan has no delete mutation; CLI deployment is ServiceAccount
        ("policy", "ensure"): None,         # shared persistent fixture, never session-scoped
        ("role", "ensure"): None,           # AWS IAM in the lease account, which dies with the lease
        ("user", "ensure"): None,           # Okta; `user delete` is the inverse the reaper calls
    }

    def test_every_ensure_verb_names_what_the_sweep_reaches(self):
        self.assertEqual({v for v in wz.VERBS if v[1] == "ensure"}, set(self.FOOTPRINT))
        for verb, created in self.FOOTPRINT.items():
            if created:
                self.assertIn(created, wz._SWEEP_TYPES, verb)

    def test_ensure_names_on_the_stem(self):
        """Every `ensure` in FOOTPRINT that leaves a swept Wiz resource names it on the session stem
        (`lab-<sid>`), so the reaper's prefix sweep reaches what the verb creates."""
        ec = EnsureContract()
        ec.setUpClass()
        try:
            rows = ec.rows()
            stem = wz._lab_stem(EnsureContract.ENV["INSTRUQT_SESSION_ID"])
            for verb, sweep_type in self.FOOTPRINT.items():
                if not sweep_type:
                    continue
                with self.subTest(verb=verb):
                    if verb in rows:
                        code, wiz = ec._run(verb, rows[verb]["argv"], rows[verb]["absent"])
                        create_fn = rows[verb]["creates"][0]
                    elif verb == ("k8sconnector", "ensure"):
                        kc = K8sConnectorGrading()
                        fields = {"connectors": _conn(), "createConnector": {"connector": InspectContract.K8S}}
                        code, wiz = kc._run(verb, ["--cluster", stem], fields)
                        create_fn = "createConnector"
                    else:
                        self.fail(f"unhandled swept ensure verb {verb}")
                    self.assertEqual(code, 0)
                    created_name = wz._input_name(wiz.sent(create_fn)[0]["input"])
                    self.assertIsInstance(created_name, str)
                    self.assertTrue(created_name.startswith(stem), f"{verb} created {created_name!r}, want {stem}*")
        finally:
            ec.tearDownClass()

    SA_HANDLER: typing.ClassVar = {"list": "serviceAccounts", "filter": "name", "soft": True,
                                   "delete": "deleteServiceAccount", "deleter": None}

    def test_a_cli_deployments_service_account_is_reaped_through_its_deployment(self):
        # deleteServiceAccount rejects an internal type:CLI account ("Internal service account cannot
        # be deleted"), so the uniform path is a permanent FAILED that retains the session's user.
        name = "lab-s1-cli-deployment-26dc83b5-503a-4725-a087-0764b1ef671d"
        sent = []

        def _gql(_tok, _dc, query, variables=None):
            sent.append(query)
            if "deployments" in query:
                return {"deployments": {"nodes": [{"id": "dep1", "name": "lab-s1-cli"}]}}, None
            return {}, None

        with mock.patch.object(_owner("_gql"), "_gql", side_effect=_gql), \
             mock.patch.object(_owner("_reap_find"), "_reap_find", return_value=([], None)):
            outcome, detail = wz._reap_service_account("tok", "dc", self.SA_HANDLER, "sa1", name)
        self.assertEqual((outcome, detail), (wz.REMOVED, None))
        self.assertTrue(any("deleteCliDeployment" in q for q in sent))
        self.assertFalse(any("deleteServiceAccount" in q for q in sent))

    def test_a_service_account_nobody_owns_still_takes_the_uniform_delete(self):
        # The sensor account comes from createServiceAccount and is deletable directly; what routes it
        # there is the record's own null `integration`, not its name.
        with mock.patch.object(_owner("_gql"), "_gql",
                               return_value=({"serviceAccount": {"id": "sa1", "integration": None}}, None)), \
             mock.patch.object(_owner("_reap_delete_uniform"), "_reap_delete_uniform",
                               return_value=(wz.REMOVED, None)) as uni:
            wz._reap_service_account("tok", "dc", self.SA_HANDLER, "sa1", "lab-s1-sensor")
        uni.assert_called_once()

    def test_an_integrations_service_account_is_reaped_through_its_integration(self):
        # deleteServiceAccount refuses a type:INTEGRATION account with an opaque internal error, so the
        # owning integration is the only handle and the uniform path is a permanent FAILED.
        sent = []

        def _gql(_tok, _dc, query, variables=None):
            sent.append(query)
            if "serviceAccount(" in query:
                return {"serviceAccount": {"id": "sa1", "name": "lab-s1-mcp_%s" % ("a" * 36),
                                           "type": "INTEGRATION",
                                           "integration": {"id": "int1", "name": "lab-s1-mcp"}}}, None
            return {}, None

        with mock.patch.object(_owner("_gql"), "_gql", side_effect=_gql), \
             mock.patch.object(_owner("_reap_find"), "_reap_find", return_value=([], None)):
            outcome, detail = wz._reap_service_account("tok", "dc", self.SA_HANDLER, "sa1",
                                                       "lab-s1-mcp_" + "a" * 36)
        self.assertEqual((outcome, detail), (wz.REMOVED, None))
        self.assertTrue(any("deleteIntegration" in q for q in sent))
        self.assertFalse(any("deleteServiceAccount" in q for q in sent))

    def test_a_cli_service_account_whose_deployment_is_gone_does_not_block(self):
        # Nothing left can delete the record, so blocking would retain the user with no pass able to
        # clear it.
        name = "lab-s1-cli-deployment-26dc83b5-503a-4725-a087-0764b1ef671d"
        with mock.patch.object(_owner("_gql"), "_gql", return_value=({"deployments": {"nodes": []}}, None)):
            outcome, detail = wz._reap_service_account("tok", "dc", self.SA_HANDLER, "sa1", name)
        self.assertEqual(outcome, wz.UNKNOWN)
        self.assertIn("lab-s1-cli", detail)
        self.assertEqual(wz._reap_exit(wz.Counter({wz.UNKNOWN: 1})), 0)

    def test_cli_deployment_lookup_pages_past_page_one_and_surfaces_pagination_error(self):
        name = "lab-s1-cli-deployment-26dc83b5-503a-4725-a087-0764b1ef671d"
        cursors = []

        def _gql(_tok, _dc, query, variables=None):
            if "deployments" in query:
                after = (variables or {}).get("after")
                cursors.append(after)
                if after is None:
                    return {"deployments": {"nodes": [{"id": "other", "name": "lab-s1-cli-extra"}],
                                            "pageInfo": {"hasNextPage": True, "endCursor": "c1"}}}, None
                return {"deployments": {"nodes": [{"id": "dep2", "name": "lab-s1-cli"}],
                                        "pageInfo": {"hasNextPage": False, "endCursor": None}}}, None
            return {}, None

        with mock.patch.object(_owner("_gql"), "_gql", side_effect=_gql), \
             mock.patch.object(_owner("_reap_find"), "_reap_find", return_value=([], None)):
            outcome, detail = wz._reap_service_account("tok", "dc", self.SA_HANDLER, "sa1", name)
        self.assertEqual((outcome, detail, cursors), (wz.REMOVED, None, [None, "c1"]))

        bad_page = {"deployments": {"nodes": [], "pageInfo": {"hasNextPage": True, "endCursor": None}}}
        with mock.patch.object(_owner("_gql"), "_gql", return_value=(bad_page, None)):
            outcome, detail = wz._reap_service_account("tok", "dc", self.SA_HANDLER, "sa1", name)
        self.assertEqual(outcome, wz.FAILED)
        self.assertIn("deployment lookup failed (hasNextPage without an endCursor)", detail)

    def test_reap_enumeration_surfaces_graphql_errors(self):
        with mock.patch.object(_owner("_gql"), "_gql", return_value=({}, [{"message": "denied"}])):
            actions, alert = wz._reap_enumerate("tok", "dc", "lab-s1@example.com", 60)
        self.assertEqual(actions, [])
        self.assertIn("denied", alert)

    def test_reap_enumeration_filters_success_user_account_and_pages_500(self):
        seen = []

        def fake_gql(_tok, _dc, qy, _vars=None):
            seen.append(qy)
            return {"auditLogEntries": {"nodes": [], "pageInfo": {"hasNextPage": False}}}, []

        with mock.patch.object(_owner("_gql"), "_gql", fake_gql):
            actions, alert = wz._reap_enumerate("tok", "dc", "lab-s1@example.com", 60)
        self.assertEqual((actions, alert), ([], None))
        self.assertIn("first: 500", seen[0])
        self.assertIn("status: [SUCCESS]", seen[0])
        self.assertIn("userType: [USER_ACCOUNT]", seen[0])

    def _reap(self, outcome_or_actions, sweep=None):
        """cmd_reap over one audit outcome, with the sweep stubbed out. Returns the exit code."""
        one = (outcome_or_actions, "review") if isinstance(outcome_or_actions, str) else None
        actions = [("CreateWidget", "lab-bapr82q9xmm5-w")] if one else []
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("tok", "dc", "tid")), \
             mock.patch.object(_owner("_reap_enumerate"), "_reap_enumerate", return_value=(actions, None)), \
             mock.patch.object(_owner("_reap_one"), "_reap_one", return_value=one), \
             mock.patch.object(_owner("_reap_sweep_type"), "_reap_sweep_type", return_value=sweep or wz.Counter()), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
             exits() as cm:
            call(wz.cmd_reap, ["--session", "bapr82q9xmm5", "--commit"])
        return cm.code

    def test_committed_reap_exits_3_when_enumeration_is_incomplete(self):
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("tok", "dc", "tid")), \
             mock.patch.object(_owner("_reap_enumerate"), "_reap_enumerate", return_value=([], "denied")), \
             mock.patch.object(_owner("_reap_sweep_type"), "_reap_sweep_type", return_value=wz.Counter()), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
             exits() as cm:
            call(wz.cmd_reap, ["--session", "bapr82q9xmm5", "--commit"])
        self.assertEqual(cm.code, 3)

    def test_dry_run_reap_exits_3_on_failed_tally_and_0_on_non_failed(self):
        self.assertEqual(
            exit_code(wz.cmd_reap, ["--session", "bapr82q9xmm5"], wiz=FakeWiz(),
                      _reap_enumerate=([], "denied"), _reap_sweep_type=wz.Counter()),
            3,
        )
        self.assertEqual(
            exit_code(wz.cmd_reap, ["--session", "bapr82q9xmm5"], wiz=FakeWiz(),
                      _reap_enumerate=([], None),
                      _reap_sweep_type=wz.Counter({wz.REMOVED: 1, wz.DEFERRED: 1})),
            0,
        )

    def test_reap_commit_requires_play_id_while_dry_run_accepts_any_session(self):
        for bad in ("bapr", "bapr82q9xmm5x", "BAPR82Q9XMM5", "bapr-2q9xmm5"):
            err = io.StringIO()
            with mock.patch.object(_owner("token_and_dc"), "token_and_dc") as tok:
                code = exit_code(wz.cmd_reap, ["--session", bad, "--commit"], err=err)
            self.assertEqual(code, 2, bad)
            self.assertIn(f"--session {bad} is not an Instruqt play id (12 chars [a-z0-9]); "
                          "refusing to sweep with --commit", err.getvalue())
            tok.assert_not_called()
        code = exit_code(wz.cmd_reap, ["--session", "bapr"], wiz=FakeWiz(),
                         _reap_enumerate=([], None), _reap_sweep_type=wz.Counter())
        self.assertEqual(code, 0)

    def test_reap_sweep_matches_stem_on_a_delimiter(self):
        owned = [
            "lab-bapr",
            "lab-bapr-connector",
            "lab-bapr-k8s",
            "lab-bapr-sensor",
            "lab-bapr-api",
            "lab-bapr-cli",
            "lab-bapr-cli-deployment-26dc83b5-503a-4725-a087-0764b1ef671d",
            "lab-bapr-mcp",
            "lab-bapr-mcp_26dc83b5-503a-4725-a087-0764b1ef671d",
            "lab-bapr-night-watch",
            "lab-bapr-WizCustomRole",
            "lab-bapr@wizlabs.cloudseclabs.io",
        ]
        siblings = [
            "lab-bapr82q9xmm5",
            "lab-bapr82q9xmm5-k8s",
            "lab-bapr82q9xmm5-connector",
            "lab-bapr_other",
        ]
        nodes = [{"id": f"id-{i}", "name": nm} for i, nm in enumerate(owned + siblings)]
        deleted = []
        with mock.patch.object(_owner("_reap_handler"), "_reap_handler", return_value=self.HANDLER), \
             mock.patch.object(_owner("_reap_list"), "_reap_list", return_value=(nodes, None)), \
             mock.patch.object(_owner("_reap_delete"), "_reap_delete",
                               side_effect=lambda _t, _d, _h, _id, nm: (deleted.append(nm), (wz.REMOVED, None))[1]), \
             contextlib.redirect_stdout(io.StringIO()):
            tally = wz._reap_sweep_type("tok", "dc", "Report", "lab-bapr", True)
        self.assertEqual(deleted, owned)
        self.assertEqual(tally, wz.Counter({wz.REMOVED: len(owned)}))

    def test_connector_sweep_selects_outpost_and_deletes_connector_bound_to_session_outpost(self):
        queries, deleted = [], []

        def gql(_tok, _dc, query, variables=None):
            queries.append(query)
            if "ReapList" in query:
                if '"lab-bapr"' in query:
                    return {"connectors": {"nodes": [
                        {"id": "c-own", "name": "lab-bapr-connector", "outpost": None},
                        {"id": "c-bound", "name": "console-aws", "outpost": {"name": "lab-bapr"}},
                        {"id": "c-other", "name": "console-other", "outpost": {"name": "lab-other"}},
                    ]}}, []
                return {"connectors": {"nodes": []}}, []
            if "deleteConnector" in query:
                deleted.append(variables["id"])
            return {}, []

        with mock.patch.object(_owner("_gql"), "_gql", side_effect=gql), contextlib.redirect_stdout(io.StringIO()):
            tally = wz._reap_sweep_type("tok", "dc", "Connector", "lab-bapr", True)
        self.assertTrue(any("outpost { name }" in q for q in queries))
        self.assertEqual(deleted, ["c-own", "c-bound"])
        self.assertEqual(tally, wz.Counter({wz.REMOVED: 2}))

    def test_connector_sweep_skips_child_connector_bound_to_session_outpost(self):
        queries, deleted = [], []
        stem = "lab-7nph2tnq4kfn"

        def gql(_tok, _dc, query, variables=None):
            queries.append(query)
            if "ReapList" in query:
                if f'"{stem}"' in query and not deleted:
                    return {"connectors": {"nodes": [
                        {"id": "c-child", "name": "ECR in lab-7nph2tnq4kfn-connector",
                         "type": {"id": "ecr"}, "outpost": {"name": stem}},
                        {"id": "c-parent", "name": "lab-7nph2tnq4kfn-connector",
                         "type": {"id": "aws"}, "outpost": {"name": stem}},
                    ]}}, []
                return {"connectors": {"nodes": []}}, []
            if "deleteConnector" in query:
                deleted.append(variables["id"])
            return {}, []

        out = io.StringIO()
        with mock.patch.object(_owner("_gql"), "_gql", side_effect=gql), contextlib.redirect_stdout(out):
            tally = wz._reap_sweep_type("tok", "dc", "Connector", stem, True)
        self.assertTrue(any("type { id }" in q and "outpost { name }" in q for q in queries))
        self.assertEqual(deleted, ["c-parent"])
        self.assertEqual(tally, wz.Counter({wz.REMOVED: 1, wz.UNKNOWN: 1}))
        self.assertEqual(tally[wz.FAILED], 0)
        self.assertIn(
            "REVIEW child connector 'ECR in lab-7nph2tnq4kfn-connector' (type ecr): "
            "builtin, not deletable by us, left in place",
            out.getvalue(),
        )

    def test_which_outcomes_keep_the_user_and_the_retry(self):
        # DEFERRED and FAILED both earn one more daily pass, and they exit differently because only one
        # of them needs a human: a deferred Outpost uninstall is the documented lifecycle, and sharing
        # exit 3 with FAILED made every night of a normal multi-pass teardown page. Residue we cannot
        # act on (UNKNOWN) is not cleanup that failed, or the reaper would retain every lab-<sid>@ user
        # it was built to delete.
        # OPERATOR is residue only a human clears and the user record is no handle to it: an Outpost
        # left PARTIALLY_UNINSTALLED by te-aws-outpost-trust-201's own cleanup (every play) exited 3, so
        # reap_orphans retained lab-<sid>@ and one user accumulated per play (ghtvgsxcgphw, k8m01846391n)
        # although the Outpost is found by its name lab-<sid>, never through the user.
        for outcome, want in [(wz.REMOVED, 0), (wz.ABSENT, 0), (wz.UNKNOWN, 0), (wz.DEFERRED, 4), (wz.FAILED, 3),
                              (wz.OPERATOR, 5)]:
            with self.subTest(outcome=outcome):
                self.assertEqual(self._reap(outcome), want)
        self.assertEqual(self._reap(None, sweep=wz.Counter({wz.FAILED: 1})), 3)  # a sweep that did not finish
        # A failure outranks a deferral and operator residue: the pass that needs an operator must not
        # read as self-healing, and a failure must not read as a record the user can be let go of.
        self.assertEqual(self._reap(wz.DEFERRED, sweep=wz.Counter({wz.FAILED: 1})), 3)
        self.assertEqual(self._reap(wz.OPERATOR, sweep=wz.Counter({wz.FAILED: 1})), 3)
        self.assertEqual(self._reap(wz.OPERATOR, sweep=wz.Counter({wz.DEFERRED: 1})), 5)

    def test_reap_one_reports_failed_when_delete_does_not_remove_resource(self):
        found = [(["id1"], None), (["id1"], None)]
        with mock.patch.object(_owner("_reap_handler"), "_reap_handler", return_value=self.HANDLER), \
             mock.patch.object(_owner("_reap_find"), "_reap_find", side_effect=found), \
             mock.patch.object(_owner("_gql"), "_gql", return_value=({}, [{"message": "denied"}])):
            outcome, review = wz._reap_one("tok", "dc", "CreateReport", "lab-s1-report", True, "lab-s1")
        self.assertEqual(outcome, wz.FAILED)
        self.assertIn("denied", review)

    def test_a_delete_id_is_a_variable_never_spliced_into_the_document(self):
        hostile = 'x" }) { _stub } } mutation { deleteTenant(input: { id: "y'
        sent = []

        def gql(tok, dc, query, variables=None):
            sent.append((query, variables))
            return {}, []

        with mock.patch.object(_owner("_gql"), "_gql", gql), \
             mock.patch.object(_owner("_reap_find"), "_reap_find", return_value=([], None)):
            outcome, _ = wz._reap_delete_uniform("tok", "dc", self.HANDLER, hostile, "lab-s1-report")
        self.assertEqual(outcome, wz.REMOVED)
        (query, variables), = sent
        self.assertIn(self.HANDLER["delete"], query)
        self.assertNotIn(hostile, query)
        self.assertEqual(variables, {"id": hostile})

    def test_committed_reap_leaves_non_stem_audit_matches_in_place(self):
        actions = [
            ("CreateReport", "lab-bapr82q9xmm5-r"),
            ("CreateReport", "Q3 report"),
            ("CreateReport", "lab-bapr82q9xmm5x-r"),
            ("CreateReport", "old"),
        ]
        found = [
            (["rep-own-123456"], None),
            (["rep-q3-987654"], None),
            (["rep-sib-abcdef"], None),
            ([], None),
        ]
        deleted = []
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("tok", "dc", "tid")), \
             mock.patch.object(_owner("_reap_enumerate"), "_reap_enumerate", return_value=(actions, None)), \
             mock.patch.object(_owner("_reap_handler"), "_reap_handler", return_value=self.HANDLER), \
             mock.patch.object(_owner("_reap_find"), "_reap_find", side_effect=found), \
             mock.patch.object(_owner("_reap_delete"), "_reap_delete",
                               side_effect=lambda _t, _d, _h, rid, nm: (deleted.append((rid, nm)),
                                                                        (wz.REMOVED, None))[1]), \
             mock.patch.object(_owner("_reap_sweep_type"), "_reap_sweep_type",
                               return_value=wz.Counter({wz.REMOVED: 1})), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
             exits() as cm:
            call(wz.cmd_reap, ["--session", "bapr82q9xmm5", "--commit"])
        self.assertEqual(cm.code, 0)
        self.assertEqual(deleted, [("rep-own-123456", "lab-bapr82q9xmm5-r")])
        self.assertIn("REVIEW audit-only Report 'Q3 report' (rep-q3-9): not stem-owned, left in place",
                      out.getvalue())
        self.assertIn("REVIEW audit-only Report 'lab-bapr82q9xmm5x-r' (rep-sib-): not stem-owned, left in place",
                      out.getvalue())
        swept = len(wz._SWEEP_TYPES)
        self.assertIn(f"# {1 + swept} removed (2 audit-only), 1 absent, 0 deferred, 2 unknown, 0 operator, 0 failed",
                      err.getvalue())

    def test_slot_claims_are_reaped(self):
        claims = {
            "01": "lab-bapr82q9xmm5",
            "02": "lab-other",
            "03": "lab-expired",
            "other-lab/01": "lab-bapr82q9xmm5",
            "other-lab/02": "lab-other",
        }
        ages = {"02": 60, "03": wz.CLAIM_TTL_S + 60, "other-lab/02": 60}
        prs = [
            {"number": 7, "state": "open", "head": {"ref": "patch/lab-bapr82q9xmm5"}},
            {"number": 8, "state": "open", "head": {"ref": "patch/lab-expired"}},
            {"number": 9, "state": "open", "head": {"ref": "patch/lab-other"}},
        ]
        branches = {
            "main": "mainsha",
            "patch/lab-bapr82q9xmm5": "s1sha",
            "patch/lab-expired": "expsha",
            "patch/lab-other": "othsha",
        }
        gh_dry, out_dry, err_dry = (
            FakeGitHub(claims=dict(claims), claim_ages=dict(ages), prs=prs, branches=branches),
            io.StringIO(), io.StringIO(),
        )
        code = exit_code(wz.cmd_reap, ["--session", "bapr82q9xmm5"], wiz=FakeWiz(), env=GitHubContract.GH_ENV,
                         out=out_dry, err=err_dry, _gh_call=gh_dry,
                         _reap_enumerate=([], None), _reap_sweep_type=wz.Counter())
        self.assertEqual(code, 0)
        self.assertFalse([c for c in gh_dry.calls if c[0] in ("DELETE", "PATCH")], "dry-run must not mutate")
        self.assertIn("DRY-RUN would release slot juice-shop-101/01", out_dry.getvalue())
        self.assertIn("DRY-RUN would release slot juice-shop-101/03", out_dry.getvalue())
        self.assertIn("DRY-RUN would release slot other-lab/01", out_dry.getvalue())
        self.assertNotIn("02", out_dry.getvalue())
        self.assertIn("3 slot(s)", err_dry.getvalue())

        gh, out, err = (
            FakeGitHub(claims=dict(claims), claim_ages=dict(ages), prs=prs, branches=branches),
            io.StringIO(), io.StringIO(),
        )
        code = exit_code(wz.cmd_reap, ["--session", "bapr82q9xmm5", "--commit"], wiz=FakeWiz(),
                         env=GitHubContract.GH_ENV, out=out, err=err, _gh_call=gh,
                         _reap_enumerate=([], None), _reap_sweep_type=wz.Counter())
        self.assertEqual(code, 0)
        deletes = [p for m, p in gh.calls if m == "DELETE"]
        self.assertEqual(deletes, [
            f"{gh.CONTROL}/git/refs/{wz.CLAIM_NS}/juice-shop-101/slot-01",
            "/repos/wiz-training/te-code-juice-shop-101-01/git/refs/heads/patch/lab-bapr82q9xmm5",
            f"{gh.CONTROL}/git/refs/{wz.CLAIM_NS}/juice-shop-101/slot-03",
            "/repos/wiz-training/te-code-juice-shop-101-03/git/refs/heads/patch/lab-expired",
            f"{gh.CONTROL}/git/refs/{wz.CLAIM_NS}/other-lab/slot-01",
            "/repos/wiz-training/te-code-other-lab-01/git/refs/heads/patch/lab-bapr82q9xmm5",
        ])
        self.assertFalse([p for _, p in gh.calls if re.search(r"refs/claims/|matching-refs/claims/", p)])
        self.assertEqual(gh.claims, {"02": "lab-other", "other-lab/02": "lab-other"})
        self.assertEqual([p["state"] for p in gh.prs], ["closed", "closed", "open"])
        self.assertEqual(gh.branches, {"main": "mainsha", "patch/lab-other": "othsha"})
        self.assertIn("released slot juice-shop-101/01", out.getvalue())
        self.assertIn("released slot juice-shop-101/03", out.getvalue())
        self.assertIn("released slot other-lab/01", out.getvalue())
        self.assertIn("3 slot(s)", err.getvalue())

        # A claim raced away between the ref list and DELETE answers 422 and counts as absent, not removed.
        gh_raced, out_r, err_r = FakeGitHub(claims={"01": "lab-bapr82q9xmm5"}), io.StringIO(), io.StringIO()

        def raced(method, path, body=None, token=None):
            if method == "DELETE":
                gh_raced.claims.clear()
            return gh_raced(method, path, body, token)

        code = exit_code(wz.cmd_reap, ["--session", "bapr82q9xmm5", "--commit"], wiz=FakeWiz(),
                         env=GitHubContract.GH_ENV, out=out_r, err=err_r, _gh_call=raced,
                         _reap_enumerate=([], None), _reap_sweep_type=wz.Counter())
        self.assertEqual(code, 0)
        self.assertIn("absent slot juice-shop-101/01", out_r.getvalue())
        self.assertIn("1 absent", err_r.getvalue())
        self.assertIn("0 slot(s)", err_r.getvalue())

    def test_slot_sweep_without_app_secret_is_a_note_not_a_failure(self):
        gh, err = FakeGitHub(claims={"01": "lab-bapr82q9xmm5"}), io.StringIO()
        code = exit_code(wz.cmd_reap, ["--session", "bapr82q9xmm5", "--commit"], wiz=FakeWiz(), env={}, err=err,
                         _gh_call=gh, _reap_enumerate=([], None),
                         _reap_sweep_type=wz.Counter({wz.REMOVED: 1}))
        self.assertEqual(code, 0)
        self.assertEqual(gh.calls, [])
        self.assertIn("slot claims: WIZ_LABS_GH_APP not set, not swept", err.getvalue())
        swept = len(wz._SWEEP_TYPES)
        self.assertIn(f"# {swept} removed (0 audit-only), 0 absent, 0 deferred, 0 unknown, 0 operator, 0 failed, "
                      "0 slot(s)", err.getvalue())

    def test_slot_sweep_transport_failure_defers(self):
        gh, out, err = FakeGitHub(fail=True), io.StringIO(), io.StringIO()
        code = exit_code(wz.cmd_reap, ["--session", "bapr82q9xmm5", "--commit"], wiz=FakeWiz(),
                         env=GitHubContract.GH_ENV, out=out, err=err, _gh_call=gh, _reap_enumerate=([], None),
                         _reap_sweep_type=wz.Counter({wz.REMOVED: 1}))
        self.assertEqual(code, 4)
        self.assertIn("lab-bapr82q9xmm5", out.getvalue())
        swept = len(wz._SWEEP_TYPES)
        self.assertIn(f"# {swept} removed (0 audit-only), 0 absent, 1 deferred, 0 unknown, 0 operator, 0 failed, "
                      "0 slot(s)", err.getvalue())

    def test_slot_sweep_supports_multi_stem_batch_and_skip_env_override(self):
        claims = {
            "01": "lab-bapr82q9xmm5",
            "02": "lab-ghtvgsxcgphw",
            "03": "lab-live",
            "04": "lab-expired",
        }
        ages = {"03": 60, "04": wz.CLAIM_TTL_S + 60}
        gh = FakeGitHub(claims=dict(claims), claim_ages=dict(ages))
        wz._TOKEN.clear()
        with mock.patch.dict(wz.os.environ, GitHubContract.GH_ENV, clear=True), \
             mock.patch.object(_owner("_gh_call"), "_gh_call", gh), \
             contextlib.redirect_stdout(io.StringIO()):
            res = wz.codelab.release_claims_for({"lab-bapr82q9xmm5", "lab-ghtvgsxcgphw"}, True)
        self.assertEqual(res, [
            ("juice-shop-101", "01", "removed"),
            ("juice-shop-101", "02", "removed"),
            ("juice-shop-101", "04", "removed"),
        ])
        self.assertEqual(gh.claims, {"03": "lab-live"})
        matching_gets = [p for m, p in gh.calls if m == "GET" and "/git/matching-refs/" in p]
        self.assertEqual(len(matching_gets), 1)

        # WIZLAB_SKIP_SLOT_SWEEP=1 skips GitHub calls in subprocesses when reap_orphans sweeps once.
        gh_skip, err_skip = FakeGitHub(claims={"01": "lab-bapr82q9xmm5"}), io.StringIO()
        skip_env = {**GitHubContract.GH_ENV, "WIZLAB_SKIP_SLOT_SWEEP": "1"}
        code = exit_code(wz.cmd_reap, ["--session", "bapr82q9xmm5", "--commit"], wiz=FakeWiz(),
                         env=skip_env, err=err_skip, _gh_call=gh_skip,
                         _reap_enumerate=([], None), _reap_sweep_type=wz.Counter())
        self.assertEqual(code, 0)
        self.assertEqual(gh_skip.calls, [])

    def _outpost_reap(self, status, delete_err=None, status_err=None):
        """Drives the real _reap_outpost. Returns (outcome, detail, mutations issued)."""
        sent = []

        def gql(tok, dc, query, variables=None):
            if query is wz.OUTPOST_Q:
                if status_err:
                    return {}, [{"message": status_err}]
                return {"outpost": ({"id": "o1", "status": status} if status else None)}, []
            sent.append(FakeWiz._FIELD.match(query).group(1))
            return {}, ([{"message": delete_err}] if delete_err else [])

        with mock.patch.object(_owner("_gql"), "_gql", gql):
            outcome, detail = wz._reap_outpost("tok", "dc", None, "o1", "lab-s1")
        return outcome, detail, sent

    def test_a_live_outpost_is_uninstalled_then_deferred_never_deleted(self):
        # deleteOutpost fails on a live record, so the sweep must not try it; the reaper also must not
        # sit in a poll loop inside a cron container.
        outcome, _detail, sent = self._outpost_reap("CONNECTED")
        self.assertEqual((outcome, sent), (wz.DEFERRED, ["uninstallOutpost"]))

    def test_an_uninstalling_outpost_is_deferred_without_a_second_uninstall(self):
        # Every status carrying UNINSTALL is in or past the flow, and the second uninstall is the call
        # that refuses — so the record defers on its own, not on a refused mutation.
        outcome, _detail, sent = self._outpost_reap("UNINSTALLING")
        self.assertEqual((outcome, sent), (wz.DEFERRED, []))

    def test_a_stuck_outpost_gets_one_deleteOutpost_per_pass_and_the_refusal_is_operator_residue(self):
        """An Outpost left PARTIALLY_UNINSTALLED by a lab's own cleanup (te-aws-outpost-trust-201,
        every play) was reported OPERATOR without a call, on the inference that deleteOutpost would
        refuse it; the measured refusal is of a re-fired uninstall (labkit REAP-PARTIAL-019), and the
        delete was never tried. The operator then deleted two such records from the Wiz console
        (ghtvgsxcgphw, k8m01846391n), which issues the same mutation, so the record is deletable at
        least some of the time. Each pass attempts the delete; a refusal carries the server's message
        so the first logged one settles whether the console step is ever needed. No pass re-fires the
        uninstall on a stuck status: that call is the one measured to refuse."""
        self.assertIn(wz.OPERATOR, wz._REAP_NEEDS_REVIEW)
        for status in wz._OUTPOST_STUCK:
            for delete_err, want in [(None, wz.REMOVED), ("outpost is partially uninstalled", wz.OPERATOR)]:
                with self.subTest(status=status, refused=delete_err):
                    outcome, detail, sent = self._outpost_reap(status, delete_err=delete_err)
                    self.assertEqual((outcome, sent), (want, ["deleteOutpost"]))
                    if delete_err:
                        self.assertIn(delete_err, detail)
                        self.assertIn("console", detail)
                    else:
                        self.assertIsNone(detail)

    def test_an_uninstalled_outpost_is_deleted(self):
        for status in wz._OUTPOST_DELETABLE:
            outcome, _detail, sent = self._outpost_reap(status)
            self.assertEqual((outcome, sent), (wz.REMOVED, ["deleteOutpost"]), status)

    def test_an_absent_outpost_is_absent_not_failed(self):
        self.assertEqual(self._outpost_reap(None)[0], wz.ABSENT)

    def test_an_outpost_delete_that_errors_is_failed(self):
        self.assertEqual(self._outpost_reap("UNINSTALLED", delete_err="internal error")[0], wz.FAILED)

    def test_an_unreadable_outpost_status_is_failed_not_deferred(self):
        # A guaranteed type whose state we cannot read has not been proven clean.
        self.assertEqual(self._outpost_reap("CONNECTED", status_err="denied")[0], wz.FAILED)

    def test_the_sweep_routes_outpost_through_its_own_deleter(self):
        self.assertIn("Outpost", wz._SWEEP_TYPES)
        self.assertIs(wz._reap_handler("Outpost")["deleter"], wz._reap_outpost)
        self.assertIsNone(wz._reap_handler("Report")["deleter"])


class Pagination(unittest.TestCase):
    """Every lookup that feeds a delete or an ==1 guard walks the whole connection, and a walk it cannot
    finish is a refusal, never "absent"."""

    @staticmethod
    def _pages(field, *pages, cursors=None):
        """An _api_full() fake serving `pages` in order, keyed by the `after` variable it receives."""
        cursors = cursors or [f"c{i}" for i in range(len(pages))]
        by_after = {None: 0, **{cursors[i]: i + 1 for i in range(len(pages) - 1)}}
        seen = []

        def side(query, variables):
            seen.append(variables.get("after"))
            i = by_after[variables.get("after")]
            last = i == len(pages) - 1
            page = {"hasNextPage": not last, "endCursor": None if last else cursors[i]}
            return {field: {"nodes": pages[i], "pageInfo": page}}, "tid", []
        side.seen = seen
        return side

    def test_an_exact_match_past_the_first_page_is_found(self):
        page1 = [{"id": str(i), "name": f"lab-s1-sensor-{i}"} for i in range(50)]
        side = self._pages("serviceAccounts", page1, [{"id": "sa", "name": "lab-s1-sensor"}])
        with mock.patch.object(_owner("_api_full"), "_api_full", side_effect=side):
            self.assertEqual(wz.find(wz.SENSOR_SA, "lab-s1-sensor")["id"], "sa")
        self.assertEqual(side.seen, [None, "c0"])

    def test_a_duplicate_past_the_first_page_is_deleted_by_ensure(self):
        # Before paging, `live[1:]` was computed on one page and a duplicate on the next survived.
        live = [{"id": "w1", "name": "lab-x", "enabled": True}], [{"id": "w2", "name": "lab-x", "enabled": False}]
        side = self._pages("automationWorkflows", *live)
        with mock.patch.object(_owner("_api_full"), "_api_full", side_effect=side):
            hits = wz._resolve_workflows("lab-x", exact=True)
        self.assertEqual([h["id"] for h in hits], ["w1", "w2"])

    def test_a_server_that_ignores_after_is_environment_3_not_absent(self):
        # Same page, same cursor, forever: without the guard the loop never ends or, capped, concludes
        # "absent" on a set it never finished reading.
        def side(query, variables):
            return {"cicdScanPolicies": {"nodes": [{"id": "p", "name": "other"}],
                                         "pageInfo": {"hasNextPage": True, "endCursor": "same"}}}, "tid", []
        with mock.patch.object(_owner("_api_full"), "_api_full", side_effect=side), exits() as cm:
            wz._find_policy("fixture")
        self.assertEqual(cm.code, 3)

    def test_has_next_page_without_a_cursor_is_environment_3(self):
        def side(query, variables):
            return {"outposts": {"nodes": [], "pageInfo": {"hasNextPage": True, "endCursor": None}}}, "tid", []
        with mock.patch.object(_owner("_api_full"), "_api_full", side_effect=side), exits() as cm:
            wz._resolve_outpost("lab-s1")
        self.assertEqual(cm.code, 3)

    def test_the_page_cap_is_a_refusal(self):
        def side(query, variables):
            n = int(variables.get("after") or 0)
            return {"sensors": {"nodes": [], "pageInfo": {"hasNextPage": True, "endCursor": str(n + 1)}}}, "tid", []
        with mock.patch.object(_owner("_api_full"), "_api_full", side_effect=side) as api, exits() as cm:
            wz._resolve_sensor("lab-s1")
        self.assertEqual(cm.code, 3)
        self.assertEqual(api.call_count, wz._PAGE_CAP)

    def test_a_response_without_page_info_is_one_complete_page(self):
        with fake_api(lambda q, v: ({"serviceAccounts": {"nodes": []}}, "tid")) as api:
            self.assertIsNone(wz.find(wz.SENSOR_SA, "lab-s1-sensor"))
        api.assert_called_once()

    def test_an_error_beside_a_page_is_a_refusal_not_the_whole_set(self):
        """Wiz answers a page it could not finish as data plus `errors` in one 200 body. _api_send dropped
        the errors api() had tolerated, so a sensor lookup graded the partial page as the whole set and
        a delete fed by it saw fewer objects than exist."""
        page = _conn(InspectContract.SENSOR)
        wiz = FakeWiz(sensors=FakeWiz.error("field sensors failed", beside=page))
        self.assertEqual(exit_code(wz.cmd_sensor_inspect, ["--name", "lab-x"], wiz=wiz), 3)

    # --- the reaper's list, through _gql (errors returned, never die)
    HANDLER: typing.ClassVar = {"list": "reports", "filter": "search", "delete": "deleteReport",
                                "soft": False, "deleter": None}

    def _gql_pages(self, *pages):
        side = self._pages("reports", *pages)
        return lambda tok, dc, q, v=None: (side(q, v or {})[0], []), side

    def test_the_sweep_walks_every_page_before_deleting(self):
        # The design review's F4 probe, inverted: 100 stem-named reports on page one and 3 on page two
        # are all swept, and the second request carries the first page's cursor.
        page1 = [{"id": str(i), "name": f"lab-s1-{i}"} for i in range(100)]
        page2 = [{"id": f"x{i}", "name": f"lab-s1-x{i}"} for i in range(3)]
        gql, side = self._gql_pages(page1, page2)
        with mock.patch.object(_owner("_gql"), "_gql", side_effect=gql), contextlib.redirect_stdout(io.StringIO()):
            tally = wz._reap_sweep_type("tok", "dc", "Report", "lab-s1", False)
        self.assertEqual(tally, wz.Counter({wz.REMOVED: 103}))
        self.assertEqual(side.seen, [None, "c0"])

    def test_a_sweep_that_cannot_finish_deletes_nothing_and_fails(self):
        def gql(tok, dc, q, v=None):
            if "mutation" in q:
                self.fail("a delete was issued from a partial list")
            return {"reports": {"nodes": [{"id": "r", "name": "lab-s1-r"}],
                                "pageInfo": {"hasNextPage": True, "endCursor": "same"}}}, []
        with mock.patch.object(_owner("_gql"), "_gql", side_effect=gql), contextlib.redirect_stdout(io.StringIO()):
            tally = wz._reap_sweep_type("tok", "dc", "Report", "lab-s1", True)
        self.assertEqual(tally, wz.Counter({wz.FAILED: 1}))

    def test_reap_find_collects_exact_matches_across_pages(self):
        gql, _ = self._gql_pages([{"id": "a", "name": "lab-s1-r"}], [{"id": "b", "name": "lab-s1-r"}])
        with mock.patch.object(_owner("_gql"), "_gql", side_effect=gql):
            ids, err = wz._reap_find("tok", "dc", self.HANDLER, "lab-s1-r")
        self.assertEqual((ids, err), (["a", "b"], None))

    def test_audit_enumeration_stops_at_the_cap_with_an_alert(self):
        def gql(tok, dc, q, v=None):
            n = int((v or {}).get("after") or 0)
            return {"auditLogEntries": {"nodes": [], "pageInfo": {"hasNextPage": True, "endCursor": str(n + 1)}}}, []
        with mock.patch.object(_owner("_gql"), "_gql", side_effect=gql):
            actions, alert = wz._reap_enumerate("tok", "dc", "lab-s1@example.com", 60)
        self.assertEqual(actions, [])
        self.assertIn(f"more than {wz._PAGE_CAP} pages", alert)

class CloudSelection(unittest.TestCase):
    """The AWS-blindness this fixes failed in the worst direction: a live CONNECTED GCP connector
    graded as "no connector targets", telling a learner they hadn't done what they had just done."""
    GCP_NODE: typing.ClassVar = {"id": "g", "name": "lab-s1-connector", "enabled": True,
                                 "status": "CONNECTED", "type": {"id": "gcp"},
                                 "config": {"projectId": "wiz-lab-42"}}

    def test_default_is_aws_and_bad_value_is_invocation_error(self):
        self.assertEqual(wz.parse(("connector", "inspect"), []).cloud, "aws")
        self.assertEqual(wz.parse(("connector", "inspect"), ["--cloud", "gcp"]).cloud, "gcp")
        with exits() as cm:
            wz.parse(("connector", "inspect"), ["--cloud", "oracle"])
        self.assertEqual(cm.code, 2)

    def test_gcp_connector_found_only_when_cloud_is_gcp(self):
        with fake_api(lambda q, v: ({"connectors": {"nodes": [self.GCP_NODE]}}, "tid")):
            self.assertEqual([n["id"] for n in wz.find_connector("wiz-lab-42", "gcp")], ["g"])
            self.assertEqual(wz.find_connector("wiz-lab-42", "aws"), [])  # the old bug, locked down

    def test_gcp_inspect_healthy_exit_0(self):
        with mock.patch.object(_owner("find_connector"), "find_connector", return_value=[self.GCP_NODE]), \
             exits() as cm:
            call(wz.cmd_connector_inspect, ["--cloud", "gcp", "--account-id", "wiz-lab-42", "--require", "healthy"])
        self.assertEqual(cm.code, 0)

    def test_gcp_ensure_is_create_if_absent_never_patch(self):
        # No customerRoleARN equivalent to drift, so an existing connector is a no-op, not an update.
        with mock.patch.object(_owner("find_connector"), "find_connector", return_value=[self.GCP_NODE]), \
             mock.patch.object(_owner("api"), "api") as api, exits() as cm:
            call(wz.cmd_connector_ensure, ["--cloud", "gcp", "--account-id", "wiz-lab-42"])
        self.assertEqual(cm.code, 0)
        api.assert_not_called()

    def test_gcp_create_payload_is_managed_identity_with_empty_scopes(self):
        created = {"createConnector": {"connector": {"id": "n", "name": "lab-s1-connector", "status": "INITIAL"}}}
        with mock.patch.object(_owner("find_connector"), "find_connector", return_value=[]), \
             mock.patch.object(_owner("api"), "api", return_value=(created, "tid")) as api, \
             exits() as cm:
            call(wz.cmd_connector_ensure, ["--cloud", "gcp", "--account-id", "wiz-lab-42", "--session", "s1"])
        self.assertEqual(cm.code, 0)
        payload = api.call_args[0][1]["input"]
        self.assertEqual(payload["type"], "gcp")
        self.assertEqual(payload["authParams"], {"isManagedIdentity": True, "project_id": "wiz-lab-42"})
        self.assertTrue(all(v == [] for v in payload["extraConfig"].values()))
        self.assertNotIn("customerRoleARN", json.dumps(payload))

    def test_a_flag_another_cloud_reads_is_2_and_every_shipped_combination_is_not(self):
        """A flag the verb does not read is exit 2 (SPEC.md); a flag only another cloud's path reads was
        parsed and ignored, so `--role-arn` on gcp graded as if it had bound. The None rows are the shapes
        the shipped `scripts/*.sh` call, which must keep their exit code."""
        sub, acct = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "111111111111"
        for argv, refused in (
            (["--cloud", "gcp", "--account-id", "wiz-lab-42"], None),
            (["--cloud", "azure", "--account-id", sub, "--tenant-id", "dir-1"], None),
            (["--account-id", acct, "--role-arn", f"arn:aws:iam::{acct}:role/WizAccess-Role"], None),
            (["--account-id", acct, "--outpost-name", "lab-x", "--role-arn", "a", "--scanner-role-arn", "b"], None),
            (["--cloud", "gcp", "--account-id", "wiz-lab-42", "--role-arn", "a"], "--role-arn"),
            (["--cloud", "gcp", "--account-id", "wiz-lab-42", "--outpost-name", "lab-x"], "--outpost-name"),
            (["--cloud", "gcp", "--account-id", "wiz-lab-42", "--reauth"], "--reauth"),
            (["--cloud", "azure", "--account-id", sub, "--tenant-id", "d", "--scanner-role-arn", "b"],
             "--scanner-role-arn"),
            (["--cloud", "azure", "--account-id", sub, "--tenant-id", "d", "--outpost-id", "o1"], "--outpost-id"),
            (["--account-id", acct, "--tenant-id", "dir-1"], "--tenant-id"),
            (["--cloud", "gcp", "--account-id", "wiz-lab-42", "--tenant-id", "dir-1"], "--tenant-id"),
        ):
            with self.subTest(argv=argv):
                err = io.StringIO()
                code = exit_code(wz.cmd_connector_ensure, argv, wiz=FakeWiz(), env=InspectContract.ENV, err=err)
                if refused:
                    self.assertEqual((code, refused in err.getvalue()), (2, True), err.getvalue())
                else:
                    self.assertNotEqual(code, 2, err.getvalue())

    def test_unsupported_paths_refuse_rather_than_guess(self):
        with exits() as cm:
            call(wz.cmd_connector_ensure, ["--cloud", "azure", "--account-id", "sub-1"])
        self.assertEqual(cm.code, 2)
        with exits() as cm:  # provisioning belongs to terraform, not wizlab
            call(wz.cmd_role_ensure, ["--cloud", "gcp"])
        self.assertEqual(cm.code, 2)
        with exits() as cm:  # a service principal is an IAM trust-policy concept; GCP has no twin
            call(wz.cmd_role_inspect, ["--cloud", "gcp", "--trusts-service", "eks.amazonaws.com"])
        self.assertEqual(cm.code, 2)


class TransientGraphqlErrors(unittest.TestCase):
    """Wiz returns a transient fault as a GraphQL error with HTTP 200, so _post's 5xx retry never sees
    it. Unretried, a read that 500s becomes "you didn't do the work" on a learner's screen."""

    def _post_returning(self, *responses):
        return mock.MagicMock(side_effect=list(responses))

    def test_transient_read_error_is_retried_then_succeeds(self):
        boom = {"errors": [{"message": "Internal server error"}], "data": None}
        ok = {"data": {"connectors": {"totalCount": 1}}}
        post = self._post_returning(boom, boom, ok)
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")), \
             mock.patch.object(_owner("_post"), "_post", post), mock.patch.object(wz.time, "sleep"):
            data, _ = wz.api("query Q { connectors { totalCount } }", {})
        self.assertEqual(data["connectors"]["totalCount"], 1)
        self.assertEqual(post.call_count, 3)

    def test_a_mutation_is_never_retried(self):
        # It may have applied; retrying could create a second connector.
        boom = {"errors": [{"message": "Internal server error"}], "data": None}
        post = self._post_returning(boom, boom, boom)
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")), \
             mock.patch.object(_owner("_post"), "_post", post), mock.patch.object(wz.time, "sleep"), \
             exits() as cm:
            wz.api("mutation M { createConnector { id } }", {})
        self.assertEqual(cm.code, 3)
        self.assertEqual(post.call_count, 1)

    def test_an_error_beside_data_is_returned_and_named(self):
        # Tolerated, since a mutation's warning rides the same channel — but a page the error truncated
        # must not pass as the whole set in silence, so the message reaches stderr.
        partial = {"errors": [{"message": "field x failed"}], "data": {"connectors": {"totalCount": 1}}}
        err = io.StringIO()
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")), \
             mock.patch.object(_owner("_post"), "_post", self._post_returning(partial)), \
             contextlib.redirect_stderr(err):
            data, _ = wz.api("query Q { connectors { totalCount } }", {})
        self.assertEqual(data["connectors"]["totalCount"], 1)
        self.assertIn("field x failed", err.getvalue())

    def test_transient_read_error_beside_partial_data_is_retried(self):
        partial_boom = {
            "errors": [{"message": "Internal server error"}],
            "data": {"outpost": {"id": "o1", "name": "lab-x", "status": None}},
        }
        ok = {"data": {"outpost": {"id": "o1", "name": "lab-x", "status": "CONNECTED"}}}
        post = self._post_returning(partial_boom, ok)
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")), \
             mock.patch.object(_owner("_post"), "_post", post), mock.patch.object(wz.time, "sleep"):
            data, _ = wz.api("query Q { outpost(id: \"o1\") { id name status } }", {})
        self.assertEqual(data["outpost"]["status"], "CONNECTED")
        self.assertEqual(post.call_count, 2)
        post_exhausted = self._post_returning(partial_boom, partial_boom, partial_boom)
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")), \
             mock.patch.object(_owner("_post"), "_post", post_exhausted), mock.patch.object(wz.time, "sleep"), \
             exits() as cm:
            wz.api("query Q { outpost(id: \"o1\") { id name status } }", {})
        self.assertEqual(cm.code, 3)
        self.assertEqual(post_exhausted.call_count, 3)

    def test_a_real_error_is_not_retried(self):
        bad = {"errors": [{"message": "Resource not found"}], "data": None}
        post = self._post_returning(bad, bad, bad)
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")), \
             mock.patch.object(_owner("_post"), "_post", post), exits() as cm:
            wz.api("query Q { x }", {})
        self.assertEqual(cm.code, 3)
        self.assertEqual(post.call_count, 1)

    def test_gql_retries_transient_read_error_then_succeeds_and_never_retries_a_mutation(self):
        boom = {"errors": [{"message": "Internal server error"}], "data": None}
        ok = {"data": {"reports": {"nodes": [{"id": "r1"}]}}}
        post = self._post_returning(boom, boom, ok)
        with mock.patch.object(_owner("_post"), "_post", post), mock.patch.object(wz.time, "sleep"):
            data, errs = wz._gql("t", "dc", "query Q { reports { nodes { id } } }")
        self.assertEqual((data["reports"]["nodes"], errs, post.call_count), ([{"id": "r1"}], [], 3))
        post_mut = self._post_returning(boom, boom, boom)
        with mock.patch.object(_owner("_post"), "_post", post_mut), mock.patch.object(wz.time, "sleep"):
            data, errs = wz._gql("t", "dc", 'mutation M { deleteReport(input: { id: "r1" }) { _stub } }')
        self.assertEqual((data, len(errs), post_mut.call_count), ({}, 1, 1))

    def test_null_error_message_and_non_dict_graphql_envelope_exit_3(self):
        null_err = {"errors": [{"message": None}], "data": None}
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")), \
             mock.patch.object(_owner("_post"), "_post", self._post_returning(null_err)), exits() as cm:
            wz.api("query Q { x }", {})
        self.assertEqual(cm.code, 3)
        partial_null = {"errors": [{"message": None}], "data": {"connectors": {"nodes": []}}}
        err = io.StringIO()
        with mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")), \
             mock.patch.object(_owner("_post"), "_post", self._post_returning(partial_null)), \
             contextlib.redirect_stderr(err), exits() as cm_paged:
            wz._all_nodes("query Q($after: String) { connectors(after: $after) { nodes { id } } }", {}, "connectors")
        self.assertEqual(cm_paged.code, 3)
        with mock.patch.object(_owner("_post"), "_post", self._post_returning(null_err)):
            data, errs = wz._gql("t", "dc", "query Q { x }")
        self.assertEqual((data, wz._gql_msg(errs)), ({}, "?"))
        for bad_env in ({"data": []}, {"errors": "bad"}):
            with self.subTest(bad_env=bad_env), \
                 mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")), \
                 mock.patch.object(_owner("_post"), "_post", self._post_returning(bad_env)), exits() as cm_env:
                wz.api("query Q { x }", {})
            self.assertEqual(cm_env.code, 3)


class MutationSubmissionBudget(unittest.TestCase):
    """A mutation is SENT once. Wiz applies it before answering, so a 503, a timeout or an undecodable
    body leaves the outcome unknown, and a resend creates the second connector. Reads keep the retry.
    These drive the real transport — mocking `_post` away is what let the retry hide underneath it."""

    def setUp(self):
        self.enterContext(mock.patch.object(wz.time, "sleep"))
        self.enterContext(mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")))

    def _sends(self, fn, *args, side_effect=None, body=None):
        """Returns (exit_code, submissions, message)."""
        if side_effect is None:
            cm = mock.MagicMock()
            cm.__enter__.return_value.read.return_value = body
            op = mock.MagicMock(return_value=cm)
        else:
            op = mock.MagicMock(side_effect=side_effect)
        err = io.StringIO()
        with mock.patch.object(wz.urllib.request, "urlopen", op), \
             contextlib.redirect_stderr(err), exits() as cm_exit:
            fn(*args)
        return cm_exit.code, op.call_count, err.getvalue()

    @staticmethod
    def _http(code):
        return urllib.error.HTTPError("https://x/", code, "boom", None, io.BytesIO(b"unavailable"))

    MUTATION = "mutation M { createConnector { id } }"

    def test_the_rule_is_a_property_of_the_document(self):
        self.assertEqual(wz._submissions("query Q { x }"), 3)
        self.assertEqual(wz._submissions("  { x }"), 3)  # anonymous query
        self.assertEqual(wz._submissions(self.MUTATION), 1)
        self.assertEqual(wz._submissions("subscription S { x }"), 1)  # unrecognised counts as unsafe

    def test_a_mutation_is_submitted_once_after_http_503(self):
        code, sends, msg = self._sends(wz.api, self.MUTATION, {}, side_effect=self._http(503))
        self.assertEqual((code, sends), (3, 1))
        self.assertIn("not resubmitted", msg)

    def test_a_mutation_is_submitted_once_after_a_timeout(self):
        code, sends, _ = self._sends(wz.api, self.MUTATION, {}, side_effect=TimeoutError("timed out"))
        self.assertEqual((code, sends), (3, 1))

    def test_a_mutation_is_submitted_once_when_the_response_will_not_decode(self):
        code, sends, _ = self._sends(wz.api, self.MUTATION, {}, body=b"<html>502 Bad Gateway</html>")
        self.assertEqual((code, sends), (3, 1))

    def test_a_read_still_resends_after_503(self):
        code, sends, _ = self._sends(wz.api, "query Q { connectors { id } }", {},
                                     side_effect=self._http(503))
        self.assertEqual((code, sends), (3, 3))

    def test_a_reap_delete_is_submitted_once(self):
        delete = 'mutation { deleteReport(input: { id: "r1" }) { _stub } }'
        code, sends, _ = self._sends(wz._gql, "tok", "dc", delete, side_effect=self._http(503))
        self.assertEqual((code, sends), (3, 1))


class ConnectorLookupLayers(unittest.TestCase):
    """The account LINK lags create by 1-2 min, so the fallbacks decide what a check reports during
    the window a learner is most likely to click Check."""
    GCP: typing.ClassVar = {"id": "g", "name": "lab-s1-connector", "enabled": True,
                            "status": "CONNECTED", "type": {"id": "gcp"},
                            "config": {"projectId": "proj-1"}}

    def _api(self, find=None, search=None, bytype=None, pages=None):
        """`pages` is [(nodes, next_cursor_or_None), ...] — the BY_TYPE walk, one entry per page."""
        walk = pages if pages is not None else [(bytype or [], None)]
        cursors = [c for _, c in walk]

        def side(query, variables):
            if query == wz.FIND:
                return {"connectors": {"nodes": find or []}}, "tid"
            if query == wz.SEARCH:
                return {"connectors": {"nodes": search or [], "totalCount": len(search or [])}}, "tid"
            if query == wz.BY_TYPE:
                after = variables.get("after")
                nodes, nxt = walk[0 if after is None else cursors.index(after) + 1]
                return {"connectors": {"nodes": nodes,
                                       "pageInfo": {"hasNextPage": nxt is not None, "endCursor": nxt}}}, "tid"
            return {}, "tid"
        return side

    def test_name_search_covers_the_pre_link_window(self):
        # Nothing linked yet, but the stem finds it — and BY_TYPE is never consulted.
        with fake_api(self._api(find=[], search=[self.GCP])) as api:
            self.assertEqual([n["id"] for n in wz.find_connector("proj-1", "gcp", "lab-s1")], ["g"])
        self.assertNotIn(wz.BY_TYPE, [c[0][0] for c in api.call_args_list])

    def test_search_runs_when_find_returns_only_a_foreign_connector_and_ranks_owned_first(self):
        # A linked leftover from a prior session must not retire SEARCH during the 1-2 min pre-link window
        # for this session's connector; duplicates across layers merge by id, and stem-owned ranks first,
        # then learner-named, then foreign.
        foreign = {**self.GCP, "id": "old", "name": "lab-old-connector"}
        learner = {**self.GCP, "id": "lrn", "name": "my-gcp-connector"}
        with fake_api(self._api(find=[foreign, learner], search=[foreign, self.GCP])) as api:
            got = [n["id"] for n in wz.find_connector("proj-1", "gcp", "lab-s1")]
        self.assertEqual(got, ["g", "lrn", "old"])
        self.assertNotIn(wz.BY_TYPE, [c[0][0] for c in api.call_args_list])

    def test_search_result_must_still_target_the_account(self):
        # A same-stem connector for a DIFFERENT project is not this lab's connector.
        other = {**self.GCP, "config": {"projectId": "proj-2"}}
        with fake_api(self._api(search=[other])):
            self.assertEqual(wz.find_connector("proj-1", "gcp", "lab-s1"), [])

    def test_search_ignores_child_deployments(self):
        child = {"id": "c", "name": "GAR in lab-s1-connector", "enabled": True, "status": "CONNECTED",
                 "type": {"id": "gar"}, "config": {"projectId": "proj-1"}}
        with fake_api(self._api(search=[child, self.GCP])):
            self.assertEqual([n["id"] for n in wz.find_connector("proj-1", "gcp", "lab-s1")], ["g"])

    def test_by_type_walks_past_the_first_page(self):
        """A tenant holding 104 aws connectors made `connector delete` exit 3 on every freshly leased
        account, because BY_TYPE read one page and refused to conclude. Staging calls delete before
        ensure, so every lab in the family failed to start."""
        with fake_api(self._api(pages=[([], "p2"), ([self.GCP], None)])):
            self.assertEqual([n["id"] for n in wz.find_connector("proj-1", "gcp", None)], ["g"])

    def test_a_walk_that_cannot_be_trusted_is_environment_3_not_learner_1(self):
        # hasNextPage with no endCursor: "no match" stops meaning "absent". Reporting 1 would tell a
        # learner they did nothing; it would also let `ensure` duplicate a connector it cannot see.
        with fake_api(self._api(pages=[([], "")])), \
             exits() as cm:
            wz.find_connector("proj-1", "gcp", None)
        self.assertEqual(cm.code, 3)

    def test_a_complete_walk_finding_nothing_is_still_learner_state(self):
        with fake_api(self._api(bytype=[])):
            self.assertEqual(wz.find_connector("proj-1", "gcp", None), [])

    def test_stem_is_optional_and_never_dies(self):
        with mock.patch.dict(wz.os.environ, {}, clear=True):
            self.assertIsNone(wz._stem_opt(wz.parse(("connector", "inspect"), [])))
        self.assertEqual(wz._stem_opt(wz.parse(("connector", "inspect"), ["--session", "s1"])), "lab-s1")


class AzureConnector(unittest.TestCase):
    SUB = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

    def test_uppercased_subscription_id_is_normalised(self):
        # An uppercased GUID returns totalCount 0 from Wiz rather than an error, so a check would
        # grade a healthy subscription as empty. AWS digits and GCP project ids pass through.
        self.assertEqual(wz._norm_account(self.SUB.upper()), self.SUB)
        self.assertEqual(wz._norm_account("111111111111"), "111111111111")
        self.assertEqual(wz._norm_account("wiz-lab-42"), "wiz-lab-42")

    def test_ensure_needs_a_tenant_id(self):
        with mock.patch.dict(wz.os.environ, {}, clear=True), exits() as cm:
            call(wz.cmd_connector_ensure, ["--cloud", "azure", "--account-id", self.SUB])
        self.assertEqual(cm.code, 2)

    def test_ensure_payload_is_managed_identity_with_subscription_and_tenant(self):
        created = {"createConnector": {"connector": {"id": "n", "name": "lab-s1-connector", "status": "INITIAL"}}}
        with mock.patch.object(_owner("find_connector"), "find_connector", return_value=[]), \
             mock.patch.object(_owner("api"), "api", return_value=(created, "tid")) as api, \
             exits() as cm:
            call(wz.cmd_connector_ensure, ["--cloud", "azure", "--account-id", self.SUB,
                                     "--tenant-id", "dir-1", "--session", "s1"])
        self.assertEqual(cm.code, 0)
        payload = api.call_args[0][1]["input"]
        self.assertEqual(payload["type"], "azure")
        self.assertEqual(payload["authParams"],
                         {"isManagedIdentity": True, "subscriptionId": self.SUB, "tenantId": "dir-1"})
        self.assertEqual(len(payload["extraConfig"]), 6)
        self.assertTrue(all(v == [] for v in payload["extraConfig"].values()))

    def test_ensure_checks_tenant_drift_and_reenables_disabled_connectors(self):
        env = {"INSTRUQT_SESSION_ID": "x"}
        az_live = {"id": "az1", "name": "lab-x-connector", "enabled": True, "status": "CONNECTED",
                   "type": {"id": "azure"}, "config": {"subscriptionId": self.SUB, "tenantId": "dir-1"}}
        wiz_ok = FakeWiz(connectors=_conn(az_live))
        self.assertEqual(exit_code(wz.cmd_connector_ensure,
                                   ["--cloud", "azure", "--account-id", self.SUB, "--tenant-id", "dir-1"],
                                   wiz=wiz_ok, env=env), 0)
        self.assertEqual(_mutations(wiz_ok), [])
        wiz_drift = FakeWiz(connectors=_conn(az_live))
        self.assertEqual(exit_code(wz.cmd_connector_ensure,
                                   ["--cloud", "azure", "--account-id", self.SUB, "--tenant-id", "dir-2"],
                                   wiz=wiz_drift, env=env), 3)
        self.assertEqual(_mutations(wiz_drift), [])
        for argv, node in (
            (["--account-id", "111111111111"], {**InspectContract.CONNECTOR, "enabled": False, "status": "DISABLED"}),
            (["--cloud", "gcp", "--account-id", "wiz-lab-42"],
             {**CloudSelection.GCP_NODE, "name": "lab-x-connector", "enabled": False, "status": "DISABLED"}),
            (["--cloud", "azure", "--account-id", self.SUB, "--tenant-id", "dir-1"],
             {**az_live, "enabled": False, "status": "DISABLED"}),
        ):
            with self.subTest(argv=argv):
                wiz = FakeWiz(connectors=_conn(node),
                              updateConnector={"connector": {**node, "enabled": True, "status": "CONNECTED"}})
                self.assertEqual(exit_code(wz.cmd_connector_ensure, argv, wiz=wiz, env=env), 0)
                self.assertEqual(_mutations(wiz), ["updateConnector"])
                self.assertEqual(wiz.sent("updateConnector"),
                                 [{"input": {"id": node["id"], "patch": {"enabled": True}}}])
        aws_dis_drift = {**InspectContract.CONNECTOR, "enabled": False, "status": "DISABLED",
                         "config": {"customerRoleARN": "arn:aws:iam::111111111111:role/OldRole"}}
        wiz_both = FakeWiz(connectors=_conn(aws_dis_drift),
                           updateConnector={"connector": {**InspectContract.CONNECTOR, "status": "INITIAL_SCANNING"}})
        self.assertEqual(exit_code(wz.cmd_connector_ensure, ["--account-id", "111111111111"],
                                   wiz=wiz_both, env=env), 0)
        self.assertEqual([v["input"]["patch"] for v in wiz_both.sent("updateConnector")],
                         [{"enabled": True},
                          {"authParams": {"customerRoleARN": "arn:aws:iam::111111111111:role/WizAccess-Role"}}])


class AzureRoleInspect(unittest.TestCase):
    SUB = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    OID = "11111111-2222-3333-4444-555555555555"

    DEFAULT_ARGV: typing.ClassVar = ["--cloud", "azure", "--account-id", SUB, "--role-name", "WizCustomRole"]

    def _run(self, proc, argv=None, env=None):
        env = {"WIZ_TBCMP_AZURE_APP_OBJECT_ID": self.OID} if env is None else env
        with mock.patch.object(_owner("_az"), "_az", return_value=proc) as az, \
             mock.patch.dict(wz.os.environ, env, clear=True), \
             exits() as cm:
            call(wz.cmd_role_inspect, argv if argv is not None else self.DEFAULT_ARGV)
        return cm.code, az

    def test_both_roles_assigned_exit_0(self):
        code, az = self._run(_proc(0, json.dumps(["Reader", "WizCustomRole"])))
        self.assertEqual(code, 0)
        # --fill-principal-name false is load-bearing: the default resolves names via Graph, which
        # Entra denies on this lease, so the call would fail for a non-learner reason.
        self.assertIn("--fill-principal-name", az.call_args[0])
        self.assertIn("false", az.call_args[0])

    def test_missing_role_name_flag_is_invocation_error(self):
        with mock.patch.dict(wz.os.environ, {"WIZ_TBCMP_AZURE_APP_OBJECT_ID": self.OID}, clear=True), \
             exits() as cm:
            call(wz.cmd_role_inspect, ["--cloud", "azure", "--account-id", self.SUB])
        self.assertEqual(cm.code, 2)

    def test_missing_role_exit_1(self):
        self.assertEqual(self._run(_proc(0, json.dumps(["Reader"])))[0], 1)

    def test_session_scoped_custom_role_name(self):
        argv = ["--cloud", "azure", "--account-id", self.SUB, "--role-name", "lab-s1-WizCustomRole"]
        self.assertEqual(self._run(_proc(0, json.dumps(["Reader", "lab-s1-WizCustomRole"])), argv)[0], 0)
        self.assertEqual(self._run(_proc(0, json.dumps(["Reader", "WizCustomRole"])), argv)[0], 1)

    def test_az_failure_is_environment_3(self):
        self.assertEqual(self._run(_proc(1, "", "AuthorizationFailed"))[0], 3)

    def test_missing_operator_secret_is_environment_3(self):
        self.assertEqual(self._run(_proc(0, "[]"), env={})[0], 3)


class WizTenantFacts(unittest.TestCase):
    def _run(self, params, tid="tid-1", dc="us17"):
        with mock.patch.object(_owner("api"), "api", return_value=({"managedIdentityParameters": params}, tid)), \
             mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("tok", dc, tid)), \
             mock.patch.dict(wz.os.environ, {}, clear=True), \
             mock.patch.object(wz.sys, "stdout", io.StringIO()) as out, \
             exits() as cm:
            call(wz.cmd_wiz_tenant, [])
        return cm.code, out.getvalue()

    def test_endpoint_keys_are_emitted_from_the_token_for_a_client_that_authenticates_itself(self):
        """An agent, an SDK or an MCP client authenticates on its own and cannot be handed the data
        center any other way — the Wiz MCP server reads it as the `Wiz-DataCenter` header, and a wrong
        or missing one falls back to browser OAuth with no error at all."""
        code, text = self._run({"aws": {}, "gcp": {}, "azure": {}}, dc="us17")
        self.assertEqual(code, 0)
        for line in ("WIZ_DATA_CENTER=us17", "WIZ_API_URL=https://api.us17.app.wiz.io/graphql",
                     f"WIZ_AUTH_URL={wz.auth_url()}", "WIZ_AUDIENCE=wiz-api"):
            self.assertIn(line, text)

    def test_emits_gcp_service_account(self):
        code, text = self._run({"aws": {}, "gcp": {"serviceAccountEmail": "wizabc@prod-us100.iam.gserviceaccount.com"}})
        self.assertEqual(code, 0)
        self.assertIn("WIZ_GCP_SERVICE_ACCOUNT=wizabc@prod-us100.iam.gserviceaccount.com", text)

    def test_every_key_is_emitted_every_run_empty_when_the_tenant_lacks_it(self):
        """An Instruqt exec's output key set freezes at its first reference, so a key omitted on one run
        is unresolvable to HCL forever after (te-labkit-v2/authoring/instruqt-2.0.md): a GCP-only tenant
        still emits WIZ_REMOTE_ARN, empty, and does not die for the AWS fact it lacks."""
        code, text = self._run({"aws": {}, "gcp": {"serviceAccountEmail": "wizabc@prod-us100.iam.gserviceaccount.com"}})
        self.assertEqual(code, 0)
        self.assertIn("WIZ_REMOTE_ARN=\n", text)
        self.assertIn("WIZ_AZURE_APP_ID=\n", text)

    def test_no_facts_at_all_is_environment_3(self):
        # No aws delegator, no gcp SA AND no tid in the token — nothing a caller could consume.
        self.assertEqual(self._run({"aws": {}, "gcp": {}}, tid=None)[0], 3)


class SessionVerifyCsp(unittest.TestCase):
    def _mock_wiz(self):
        return mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("tok", "dc", "tid"))

    def _mock_api(self):
        return mock.patch.object(_owner("api"), "api", return_value=({"connectors": {"totalCount": 0}}, "tid"))

    def test_no_cloud_skips_csp_probe(self):
        with self._mock_wiz(), self._mock_api(), \
             mock.patch.object(_owner("_aws"), "_aws") as csp, \
             exits() as cm:
            call(wz.cmd_session_verify, [])
        self.assertEqual(cm.code, 0)
        csp.assert_not_called()

    def test_unknown_cloud_is_invocation_error(self):
        with self._mock_wiz(), self._mock_api(), exits() as cm:
            call(wz.cmd_session_verify, ["--cloud", "oracle"])
        self.assertEqual(cm.code, 2)

    def test_missing_csp_vars_exit_3(self):
        with self._mock_wiz(), self._mock_api(), \
             mock.patch.dict(wz.os.environ, {}, clear=True), \
             exits() as cm:
            call(wz.cmd_session_verify, ["--cloud", "aws"])
        self.assertEqual(cm.code, 3)

    def test_csp_probe_failure_exit_3(self):
        env = {"AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "y"}
        with self._mock_wiz(), self._mock_api(), \
             mock.patch.dict(wz.os.environ, env, clear=True), \
             mock.patch.object(_owner("_aws"), "_aws", return_value=_proc(1, "", "ExpiredToken")), \
             exits() as cm:
            call(wz.cmd_session_verify, ["--cloud", "aws"])
        self.assertEqual(cm.code, 3)

    def test_csp_probe_success_exit_0(self):
        env = {"AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "y"}
        with self._mock_wiz(), self._mock_api(), \
             mock.patch.dict(wz.os.environ, env, clear=True), \
             mock.patch.object(_owner("_aws"), "_aws", return_value=_proc(0, '{"Account": "123456789012"}')), \
             exits() as cm:
            call(wz.cmd_session_verify, ["--cloud", "aws"])
        self.assertEqual(cm.code, 0)

    def _verify(self, cloud, env, proc, args=()):
        binary = {"aws": "_aws", "gcp": "_gcp", "azure": "_az"}[cloud]
        with self._mock_wiz(), self._mock_api(), \
             mock.patch.dict(wz.os.environ, env, clear=True), \
             mock.patch.object(_owner(binary), binary, return_value=proc), \
             contextlib.redirect_stdout(io.StringIO()), exits() as cm:
            call(wz.cmd_session_verify, ["--cloud", cloud, *args])
        return cm.code

    GCP_ENV: typing.ClassVar = {"GOOGLE_CREDENTIALS": "{}", "GOOGLE_PROJECT": "wiz-lab-42"}
    AWS_ENV: typing.ClassVar = {"AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "y"}

    def test_gcp_with_no_active_account_is_environment_3(self):
        # `gcloud auth list` exits 0 with `[]` when nothing activated, which used to pass verification
        # and left a terraform apply mid-lab to discover there are no credentials.
        self.assertEqual(self._verify("gcp", self.GCP_ENV, _proc(0, "[]")), 3)
        revoked = '[{"account": "a@b.iam.gserviceaccount.com", "status": ""}]'
        self.assertEqual(self._verify("gcp", self.GCP_ENV, _proc(0, revoked)), 3)

    def test_gcp_with_an_active_account_exits_0(self):
        active = '[{"account": "a@b.iam.gserviceaccount.com", "status": "ACTIVE"}]'
        self.assertEqual(self._verify("gcp", self.GCP_ENV, _proc(0, active)), 0)

    def test_unparseable_identity_is_environment_3(self):
        self.assertEqual(self._verify("gcp", self.GCP_ENV, _proc(0, "Updates are available")), 3)
        self.assertEqual(self._verify("aws", self.AWS_ENV, _proc(0, "")), 3)

    def test_empty_csp_stdout_exits_3_naming_the_tool_while_empty_json_containers_parse(self):
        for blank in ("", "  \n"):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), exits() as cm:
                wz._csp_json(_proc(0, blank), "az role assignment list")
            self.assertEqual(cm.code, 3)
            self.assertIn("az role assignment list: printed no JSON", err.getvalue())
        self.assertEqual(wz._csp_json(_proc(0, "[]"), "az role assignment list"), [])
        self.assertEqual(wz._csp_json(_proc(0, "{}"), "gcloud projects get-iam-policy"), {})

    def test_aws_credentials_for_another_account_cannot_pass(self):
        proc = _proc(0, '{"Account": "999999999999"}')
        self.assertEqual(self._verify("aws", self.AWS_ENV, proc, ["--account-id", "123456789012"]), 3)
        self.assertEqual(self._verify("aws", self.AWS_ENV, proc, ["--account-id", "999999999999"]), 0)

    AZ_ENV: typing.ClassVar = {"ARM_CLIENT_ID": "c", "ARM_CLIENT_SECRET": "s", "ARM_TENANT_ID": "t",
                               "ARM_SUBSCRIPTION_ID": "5da4a5ee-0000-0000-0000-000000000001"}

    def test_azure_must_be_logged_in_to_the_declared_subscription(self):
        self.assertEqual(self._verify("azure", self.AZ_ENV, _proc(0, '{"id": "other-subscription"}')), 3)
        self.assertEqual(
            self._verify("azure", self.AZ_ENV, _proc(0, '{"id": "5DA4A5EE-0000-0000-0000-000000000001"}')), 0)

    def test_gcp_and_azure_compare_the_account_id_the_way_aws_does(self):
        active = '[{"account": "a@b.iam.gserviceaccount.com", "status": "ACTIVE"}]'
        self.assertEqual(self._verify("gcp", self.GCP_ENV, _proc(0, active), ["--account-id", "other-project"]), 3)
        self.assertEqual(self._verify("gcp", self.GCP_ENV, _proc(0, active), ["--account-id", "wiz-lab-42"]), 0)
        sub = _proc(0, '{"id": "5da4a5ee-0000-0000-0000-000000000001"}')
        other = "5da4a5ee-0000-0000-0000-000000000002"
        self.assertEqual(self._verify("azure", self.AZ_ENV, sub, ["--account-id", other]), 3)
        same = self.AZ_ENV["ARM_SUBSCRIPTION_ID"].upper()
        self.assertEqual(self._verify("azure", self.AZ_ENV, sub, ["--account-id", same]), 0)

    def test_a_flag_no_cloud_path_reads_is_2(self):
        for argv, names in (
            (["--account-id", "111111111111"], "--cloud"),
        ):
            with self.subTest(argv=argv):
                err = io.StringIO()
                with self._mock_wiz(), self._mock_api():
                    code = exit_code(wz.cmd_session_verify, argv, err=err)
                self.assertEqual((code, names in err.getvalue()), (2, True), err.getvalue())


class GcpRoleInspect(unittest.TestCase):
    SA = "wizdeadbeef@prod-us100.iam.gserviceaccount.com"

    def _policy(self, roles, member=None):
        member = member or f"serviceAccount:{self.SA}"
        return json.dumps({"bindings": [{"role": r, "members": [member]} for r in roles]})

    def _run(self, proc, sa=SA):
        with mock.patch.object(_owner("_gcp"), "_gcp", return_value=proc), \
             mock.patch.object(_owner("_wiz_gcp_sa"), "_wiz_gcp_sa", return_value=sa), \
             exits() as cm:
            call(wz.cmd_role_inspect, ["--cloud", "gcp", "--account-id", "wiz-lab-42"])
        return cm.code

    def test_all_five_bound_exit_0(self):
        self.assertEqual(self._run(_proc(0, self._policy(wz.GCP_WIZ_ROLES))), 0)

    def test_one_missing_exit_1(self):
        self.assertEqual(self._run(_proc(0, self._policy(wz.GCP_WIZ_ROLES[:-1]))), 1)

    def test_bound_to_a_different_member_exit_1(self):
        other = self._policy(wz.GCP_WIZ_ROLES, member="user:someone@example.com")
        self.assertEqual(self._run(_proc(0, other)), 1)

    def test_gcloud_failure_is_environment_3(self):
        # No "not found" here means learner state: the project IS the lease, so any failure is env.
        self.assertEqual(self._run(_proc(1, "", "PERMISSION_DENIED")), 3)

    def test_empty_tenant_sa_is_environment_3(self):
        self.assertEqual(self._run(_proc(0, self._policy(wz.GCP_WIZ_ROLES)), sa=""), 3)

    def test_a_flag_the_gcp_path_does_not_read_is_2_and_the_shipped_call_is_not(self):
        # Row 1 is the live `check_wiz_roles.sh` shape; the rest name a flag only another cloud reads.
        for argv, refused in (
            (["--cloud", "gcp", "--account-id", "wiz-lab-42"], None),
            (["--cloud", "gcp", "--account-id", "wiz-lab-42", "--role-name", "WizAccess-Role"], "--role-name"),
        ):
            with self.subTest(argv=argv):
                err = io.StringIO()
                with mock.patch.object(_owner("_gcp"), "_gcp", return_value=_proc(0, self._policy(wz.GCP_WIZ_ROLES))), \
                     mock.patch.object(_owner("_wiz_gcp_sa"), "_wiz_gcp_sa", return_value=self.SA):
                    code = exit_code(wz.cmd_role_inspect, argv, err=err)
                if refused:
                    self.assertEqual((code, refused in err.getvalue()), (2, True), err.getvalue())
                else:
                    self.assertNotEqual(code, 2, err.getvalue())


class SensorDetectionGrading(unittest.TestCase):
    """SensorStatus is ACTIVE/INACTIVE only, and `search` is a server-side substring."""
    ACTIVE: typing.ClassVar = [{"id": "s1", "name": "lab-x", "status": "ACTIVE", "type": "LINUX_VIRTUAL_MACHINE"}]

    def _exit(self, argv, sensors):
        return exit_code(wz.cmd_sensor_inspect, argv, wiz=FakeWiz(sensors=_conn(*sensors)))

    def test_active_is_the_only_status_that_satisfies_active(self):
        argv = ["--name", "lab-x", "--require", "active"]
        self.assertEqual(self._exit(argv, self.ACTIVE), 0)
        self.assertEqual(self._exit(argv, [dict(self.ACTIVE[0], status="INACTIVE")]), 1)

    def test_name_matches_exactly_not_substring(self):
        # A longer name that merely contains the stem is a neighbour session's sensor.
        self.assertEqual(self._exit(["--name", "lab-x"], [dict(self.ACTIVE[0], id="s2", name="lab-xyz")]), 1)


class WorkflowGrading(unittest.TestCase):
    """Locks two things a live tenant proved and a reader would otherwise get wrong: `enabled` is the
    only publish signal (activeVersion/draftVersion/versions read null/0 on every workflow), and the
    graded branch comes from a run's outboundEdge on a SWITCH_CASE step, not from the definition."""

    LIVE: typing.ClassVar = [{"id": "w1", "name": "lab-x-night-watch", "enabled": True,
                              "project": {"name": "p"},
                              "steps": [{"id": "s1", "name": "Route", "type": "SWITCH_CASE"}]}]

    def _wiz(self, wf_nodes, run_nodes=(), issues=(), **fields):
        return FakeWiz(automationWorkflows={"nodes": wf_nodes}, automationWorkflowRuns={"nodes": list(run_nodes)},
                       validateAutomationWorkflow={"issues": list(issues)},
                       createAutomationWorkflow={"workflow": dict(self.LIVE[0], id="w1")},
                       updateAutomationWorkflow={"workflow": {"id": "w1", "name": "lab-x", "enabled": True}}, **fields)

    def _run(self, edge, stype="SWITCH_CASE"):
        return {"id": "r1", "status": "COMPLETED",
                "steps": [{"status": "COMPLETED", "outboundEdge": edge,
                           "step": {"name": "Route", "type": stype}}]}

    def _exit(self, fn, argv, wiz):
        return exit_code(fn, argv, wiz=wiz)

    def test_published_is_enabled_only(self):
        argv = ["--name", "lab-x", "--require", "published"]
        self.assertEqual(self._exit(wz.cmd_workflow_inspect, argv, self._wiz(self.LIVE)), 0)
        saved = [dict(self.LIVE[0], enabled=False)]
        self.assertEqual(self._exit(wz.cmd_workflow_inspect, argv, self._wiz(saved)), 1)

    def test_stem_matches_by_prefix_but_exact_name_pins(self):
        # The guide tells a learner to type lab-<sid>-night-watch, so the stem must match a suffixed
        # name. --exact-name is for a caller that knows the whole thing.
        self.assertEqual(self._exit(wz.cmd_workflow_inspect, ["--name", "lab-x"], self._wiz(self.LIVE)), 0)
        self.assertEqual(
            self._exit(wz.cmd_workflow_inspect, ["--name", "lab-x", "--exact-name"], self._wiz(self.LIVE)), 1)

    def test_enabled_outranks_disabled_leftover_on_same_stem(self):
        nodes = [dict(self.LIVE[0], id="old", enabled=False), self.LIVE[0]]
        self.assertEqual(
            self._exit(wz.cmd_workflow_inspect, ["--name", "lab-x", "--require", "published"],
                       self._wiz(nodes)), 0)

    def test_run_branch_grades_the_edge_taken(self):
        argv = ["--name", "lab-x", "--require", "branch", "--branch", "Malicious"]
        self.assertEqual(
            self._exit(wz.cmd_workflowrun_inspect, argv, self._wiz(self.LIVE, [self._run("Malicious")])), 0)
        self.assertEqual(
            self._exit(wz.cmd_workflowrun_inspect, argv, self._wiz(self.LIVE, [self._run("default")])), 1)

    def test_run_branch_grades_every_step_type(self):
        # A CONDITION leaves by true/false and an unbranched step by main; a verb that read only
        # SWITCH_CASE edges printed "none" on a run that demonstrably took the false edge.
        argv = ["--name", "lab-x", "--require", "branch", "--branch", "false"]
        self.assertEqual(
            self._exit(wz.cmd_workflowrun_inspect, argv, self._wiz(self.LIVE, [self._run("false", "CONDITION")])), 0)
        self.assertEqual(
            self._exit(wz.cmd_workflowrun_inspect, argv, self._wiz(self.LIVE, [self._run("true", "CONDITION")])), 1)

    def _failed_step_run(self, edge="error", status="FAILED"):
        return {"id": "r2", "status": "COMPLETED",
                "steps": [{"status": status, "outboundEdge": edge, "step": {"name": "Look up team", "type": "ECHO"}},
                          {"status": "COMPLETED", "outboundEdge": "main", "step": {"name": "Alert", "type": "ECHO"}}]}

    def test_run_error_path_needs_a_failed_step_inside_a_completed_run(self):
        # Every failed step reads outboundEdge "error", edge or no edge; the run filter admits COMPLETED
        # runs only, so FAILED-step-in-COMPLETED-run is what proves the edge was followed.
        argv = ["--name", "lab-x", "--require", "error-path"]
        self.assertEqual(
            self._exit(wz.cmd_workflowrun_inspect, argv, self._wiz(self.LIVE, [self._failed_step_run()])), 0)
        self.assertEqual(
            self._exit(wz.cmd_workflowrun_inspect, argv, self._wiz(self.LIVE, [self._run("main", "ECHO")])), 1)
        self.assertEqual(
            self._exit(wz.cmd_workflowrun_inspect, argv,
                       self._wiz(self.LIVE, [self._failed_step_run(status="COMPLETED")])), 1)
        self.assertEqual(self._exit(wz.cmd_workflowrun_inspect, argv, self._wiz(self.LIVE, [])), 1)

    def test_run_wait_dies_on_the_enum_spelling_of_canceled(self):
        # CANCELLED would never match, so a cancelled run would poll to the deadline instead of exiting 3
        # on the first read.
        wiz = self._wiz(self.LIVE, [{"id": "r1", "status": "CANCELED", "steps": []}])
        with mock.patch.object(wz.time, "sleep") as slept:
            code = exit_code(lambda argv: wz._wait_for_run("r1", timeout=60, interval=2), [], wiz=wiz)
        self.assertEqual(code, 3)
        slept.assert_not_called()

    def test_ensure_needs_a_readable_definition(self):
        self.assertEqual(self._exit(wz.cmd_workflow_ensure, ["--name", "lab-x"], self._wiz(self.LIVE)), 2)
        self.assertEqual(
            self._exit(wz.cmd_workflow_ensure, ["--name", "lab-x", "--definition", "/nope.json"],
                       self._wiz(self.LIVE)), 2)

    def test_run_ensure_rejects_unknown_initial_step(self):
        argv = ["--name", "lab-x", "--initial-step", "Nope", "--data", self._definition_file()]
        self.assertEqual(self._exit(wz.cmd_workflowrun_ensure, argv, self._wiz(self.LIVE)), 2)

    def test_run_ensure_validates_flags_before_any_request_and_emits_run_id(self):
        data_file = self._definition_file()
        for argv in (["--name", "lab-x", "--initial-step", "Route"],
                     ["--name", "lab-x", "--data", data_file],
                     ["--name", "lab-x", "--initial-step", "Route", "--data", "/nope.json"]):
            wiz = self._wiz([])
            self.assertEqual(self._exit(wz.cmd_workflowrun_ensure, argv, wiz), 2)
            self.assertEqual(wiz.calls, [])
        wiz = self._wiz(self.LIVE, [self._run("Malicious")],
                        runAutomationWorkflowTest={"workflowRun": {"id": "r1", "status": "IN_PROGRESS"}})
        out = io.StringIO()
        with tempfile.NamedTemporaryFile("w+", delete=False) as exec_out:
            exec_path = exec_out.name
        self.addCleanup(os.unlink, exec_path)
        argv = ["--name", "lab-x", "--initial-step", "Route", "--data", data_file]
        code = exit_code(wz.cmd_workflowrun_ensure, argv, wiz=wiz, out=out, env={"EXEC_OUTPUT": exec_path})
        self.assertEqual(code, 0)
        self.assertIn("RUN_ID=r1\n", out.getvalue())
        self.assertEqual(pathlib.Path(exec_path).read_text(), "RUN_ID=r1\n")

    def test_run_inspect_by_run_id_grades_only_the_named_run(self):
        older = {**self._run("false", "CONDITION"), "id": "r-old"}
        fresh = {**self._run("true", "CONDITION"), "id": "r-new"}
        wiz = self._wiz(self.LIVE, [older, fresh])
        fail_argv = ["--run-id", "r-new", "--require", "branch", "--branch", "false"]
        self.assertEqual(self._exit(wz.cmd_workflowrun_inspect, fail_argv, wiz), 1)
        self.assertEqual(wiz.sent("automationWorkflowRuns"), [{"f": {"id": {"equals": ["r-new"]}}}])
        self.assertEqual(wiz.sent("automationWorkflows"), [])
        pass_argv = ["--run-id", "r-new", "--require", "branch", "--branch", "true"]
        self.assertEqual(self._exit(wz.cmd_workflowrun_inspect, pass_argv, self._wiz(self.LIVE, [older, fresh])), 0)
        self.assertEqual(
            self._exit(wz.cmd_workflowrun_inspect, ["--run-id", "r-missing", "--require", "completed"],
                       self._wiz(self.LIVE, [older])), 1)

    def _definition_file(self):
        d = tempfile.mkdtemp()
        path = pathlib.Path(d) / "wf.json"
        path.write_text(json.dumps({"steps": [], "triggers": []}))
        self.addCleanup(shutil.rmtree, d)
        return str(path)

    def test_ensure_refuses_to_submit_an_invalid_definition(self):
        # An invalid definition is the caller's bug, not the environment's: exit 2, and the create is
        # never sent — the API's own refusal names neither the step nor the field.
        argv = ["--name", "lab-x", "--definition", self._definition_file()]
        issues = [{"target": {"stepId": "route"}, "message": "field 'name' does not exist in expression"}]
        self.assertEqual(self._exit(wz.cmd_workflow_ensure, argv, self._wiz(self.LIVE, issues=issues)), 2)

    def test_dry_run_reports_issues_without_mutating(self):
        argv = ["--name", "lab-x", "--definition", self._definition_file(), "--dry-run"]
        issues = [{"target": {"triggerId": "eventThreats"}, "message": "outbound edge references non-existent step"}]
        # Issues are the caller's bug under --dry-run as well (SPEC.md): 2, never learner-state 1.
        self.assertEqual(self._exit(wz.cmd_workflow_ensure, argv, self._wiz(self.LIVE, issues=issues)), 2)
        self.assertEqual(self._exit(wz.cmd_workflow_ensure, argv, self._wiz(self.LIVE)), 0)

    def test_issue_line_survives_a_workflow_level_target(self):
        # The workflow member of the target union carries only `_stub`, so nothing names a step.
        self.assertEqual(wz._issue_line({"target": {"_stub": None}, "message": "m"}), "workflow: m")
        self.assertEqual(wz._issue_line({"message": "m"}), "workflow: m")

    def _ensure(self, wf_nodes, *extra, name="lab-x-night-watch"):
        """The tenant after one `workflow ensure` on a valid definition."""
        wiz = self._wiz(wf_nodes)
        exit_code(wz.cmd_workflow_ensure, ["--name", name, "--definition", self._definition_file(), *extra], wiz=wiz)
        return wiz

    @staticmethod
    def _mutations(wiz):
        return [f for f, _ in wiz.calls if f.startswith(("create", "update", "delete", "publish", "revert"))]

    def test_ensure_sends_no_version_bearing_mutation(self):
        # The version refusal (SPEC.md) covers EVERY version-bearing path: the first fix removed the
        # publish call and left updateAutomationWorkflowDraft, so the same defect failed a second play.
        # This asserts the class, not the one call.
        for nodes in ([], self.LIVE):
            docs = "\n".join(self._ensure(nodes).docs)
            for banned in ("publishAutomationWorkflowVersion", "updateAutomationWorkflowDraft",
                           "revertAutomationWorkflowToVersion", "automationWorkflowVersion("):
                self.assertNotIn(banned, docs, f"sent with nodes={bool(nodes)}")

    def test_ensure_patches_a_live_workflow_and_keeps_its_id(self):
        # A rebuild drops the test runs earlier activities graded; the patch keeps the workflow id, and
        # the patch type has no projectId key.
        wiz = self._ensure(self.LIVE, "--project-id", "p1")
        sent = wiz.sent("updateAutomationWorkflow")[0]["input"]
        self.assertEqual(sent["id"], "w1")
        self.assertEqual(sent["patchStrict"]["name"], "lab-x-night-watch")
        self.assertNotIn("projectId", sent["patchStrict"])
        self.assertTrue(sent["patchStrict"]["enabled"])

    def test_ensure_leaves_a_differently_suffixed_sibling_alone(self):
        """A learner's `lab-<sid>-night-watch` is a prefix match for `--name lab-<sid>`; resolved that way,
        `ensure` renamed it to the stem through patchStrict.name and deleted every other sibling. Exact-name
        only: the sibling is neither patched nor deleted, and the stem is created beside it."""
        wiz = self._ensure(self.LIVE, name="lab-x")
        self.assertEqual(self._mutations(wiz), ["createAutomationWorkflow"])
        self.assertEqual(wiz.sent("createAutomationWorkflow")[0]["input"]["workflow"]["name"], "lab-x")
        argv = ["--name", "lab-x", "--exact-name"]
        self.assertEqual(self._exit(wz.cmd_workflow_ensure, argv, self._wiz(self.LIVE)), 2)

    def test_ensure_creates_when_absent_and_deletes_only_a_duplicate(self):
        self.assertEqual(self._mutations(self._ensure([])), ["createAutomationWorkflow"])
        self.assertEqual(self._mutations(self._ensure(self.LIVE)), ["updateAutomationWorkflow"])
        dup = [*self.LIVE, {**self.LIVE[0], "id": "w2"}]
        self.assertEqual(self._mutations(self._ensure(dup)), ["deleteAutomationWorkflow", "updateAutomationWorkflow"])

    def test_run_inspect_spans_every_workflow_on_the_stem(self):
        # Two attempts on one stem: the edge lives on the second, and grading only the first would fail a
        # learner who got there.
        two = [dict(self.LIVE[0], id="w1", name="lab-x-night-watch"),
               dict(self.LIVE[0], id="w2", name="lab-x-night-watch-2")]
        wiz = self._wiz(two, [self._run("Malicious")])
        argv = ["--name", "lab-x", "--require", "branch", "--branch", "Malicious"]
        self.assertEqual(self._exit(wz.cmd_workflowrun_inspect, argv, wiz), 0)
        self.assertEqual(sorted(wiz.sent("automationWorkflowRuns")[0]["f"]["workflowId"]["equals"]), ["w1", "w2"])


class OutpostGrading(unittest.TestCase):
    """Locks the OutpostStatus grading table and the uninstall->wait->delete order. A refactor that
    reorders the reap would silently leave an Outpost record behind, which no lab check would
    catch."""

    def _wiz(self, status, after=None, scans=None, clusters=(), regions=("us-east-1",)):
        """after: statuses `outpost(id)` returns on successive polls, for the uninstall wait.
        scans: one (successful, failed) pair per daily bucket the scan-metrics trend reports.
        clusters: the Outpost's region scan clusters — the unit invokeOutpostClusterUpdate takes."""
        seq = list(after or [])
        nodes = [] if status is None else [{"id": "o1", "name": "lab-x", "status": status,
                                             "allowedRegions": list(regions), "config": {"roleARN": "a"},
                                             "clusters": list(clusters)}]
        pts = [{"timestamp": f"d{i}", "aggregatedMetrics": {"totalScansCount": s + f, "successfulScansCount": s,
                                                            "failedScansCount": f}}
               for i, (s, f) in enumerate(scans or [])]

        def by_id(variables):
            st = seq.pop(0) if seq else status
            return None if st == "GONE" else {"id": "o1", "status": st}
        return FakeWiz(outposts={"nodes": nodes, "totalCount": len(nodes)}, outpost=by_id,
                       resourceScanMetricsTrend={"dataPoints": pts},
                       invokeOutpostClusterUpdate={"requestID": "req-1"},
                       createOutpost={"outpost": {"id": "o1", "name": "lab-x", "status": "INITIALIZING"}})

    def _exit(self, fn, argv, wiz):
        # A fake clock, not just a no-op sleep: the uninstall wait is bounded by time.monotonic(), so a
        # patched-out sleep alone would spin on the real clock for the whole --timeout.
        clock = {"t": 1000.0}
        with mock.patch.object(wz.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s)), \
             mock.patch.object(wz.time, "monotonic", lambda: clock["t"]):
            return exit_code(fn, argv, wiz=wiz)

    @staticmethod
    def _mutations(wiz):
        return [f for f, _ in wiz.calls if f.startswith(("create", "uninstall", "delete", "invoke"))]

    def test_inspect_grades_the_enum_not_the_ui_word(self):
        for status, require, want in [
            ("CONNECTED", "connected", 0),
            ("CONNECTED", "initialized", 0),      # CONNECTED is a superset of INITIALIZED
            ("INITIALIZED", "connected", 1),
            ("INITIALIZED", "initialized", 0),
            ("INITIALIZING", "initialized", 1),   # a fresh createOutpost lands here
            ("UNINSTALLED", "initialized", 1),
            ("UNINSTALLED", "exists", 0),
            ("ERROR", "connected", 1),
        ]:
            with self.subTest(status=status, require=require):
                argv = ["--name", "lab-x", "--require", require]
                self.assertEqual(self._exit(wz.cmd_outpost_inspect, argv, self._wiz(status)), want)

    def test_scanned_needs_a_successful_scan_not_just_connected(self):
        # A CONNECTED Outpost commonly has scanned nothing, so CONNECTED must not satisfy --require
        # scanned. Failed-only is also not satisfied (it means the node pool cannot snapshot), and
        # the daily buckets are summed across the window.
        for scans, want in [([], 1), ([(0, 0), (0, 0)], 1), ([(0, 3)], 1), ([(0, 0), (1, 0)], 0), ([(5, 2)], 0)]:
            with self.subTest(scans=scans):
                self.assertEqual(
                    self._exit(wz.cmd_outpost_inspect, ["--name", "lab-x", "--require", "scanned"],
                               self._wiz("CONNECTED", scans=scans)), want)

    def test_scanned_absent_outpost_never_queries_metrics(self):
        wiz = self._wiz(None, scans=[(9, 0)])
        self.assertEqual(self._exit(wz.cmd_outpost_inspect, ["--name", "lab-x", "--require", "scanned"], wiz), 1)
        self.assertEqual(wiz.sent("resourceScanMetricsTrend"), [])

    def test_inspect_name_matches_exactly_not_substring(self):
        # `search` is substring server-side; a neighbour session's longer name must not grade this one.
        wiz = FakeWiz(outposts={"nodes": [{"id": "o2", "name": "lab-xyz", "status": "CONNECTED"}]})
        self.assertEqual(self._exit(wz.cmd_outpost_inspect, ["--name", "lab-x"], wiz), 1)

    def test_ensure_needs_role_arn(self):
        self.assertEqual(self._exit(wz.cmd_outpost_ensure, ["--name", "lab-x"], self._wiz(None)), 2)

    def test_ensure_never_recreates_and_refuses_a_role_or_region_change(self):
        # A role change is a knowing delete-and-recreate: 3 naming the difference, no mutation.
        # Console-default allowedRegions [] (unrestricted) is compatible with any requested --region.
        for argv, regions, want in [
            (["--name", "lab-x", "--role-arn", "a"], ["us-east-1"], 0),
            (["--name", "lab-x", "--role-arn", "a", "--region", "us-east-1"], ["us-east-1"], 0),
            (["--name", "lab-x", "--role-arn", "a", "--region", "eu-west-1"], [], 0),
            (["--name", "lab-x", "--role-arn", "other"], ["us-east-1"], 3),
            (["--name", "lab-x", "--role-arn", "a", "--region", "eu-west-1"], ["us-east-1"], 3),
        ]:
            with self.subTest(argv=argv, regions=regions):
                wiz = self._wiz("CONNECTED", regions=regions)
                self.assertEqual(self._exit(wz.cmd_outpost_ensure, argv, wiz), want)
                self.assertEqual(self._mutations(wiz), [])

    def test_ensure_reprovisions_an_error_outpost_per_cluster(self):
        # ERROR is terminal on its own — Wiz never retries a failed provision pass — so ensure on an
        # ERROR Outpost whose cause is fixed must fire the cluster update, the only trigger that
        # re-runs it. The mutation takes a CLUSTER id, so no cluster means nothing to re-run (1).
        for clusters, want, code in [
            ([{"id": "c1", "region": "us-east-1"}], ["invokeOutpostClusterUpdate"], 0),
            ([{"id": "c1", "region": "us-east-1"}, {"id": "c2", "region": "eu-west-1"}],
             ["invokeOutpostClusterUpdate"] * 2, 0),
            ([], [], 1),
        ]:
            with self.subTest(clusters=len(clusters)):
                wiz = self._wiz("ERROR", clusters=clusters)
                argv = ["--name", "lab-x", "--role-arn", "a"]
                self.assertEqual(self._exit(wz.cmd_outpost_ensure, argv, wiz), code)
                self.assertEqual(self._mutations(wiz), want)
                self.assertEqual([v["input"]["id"] for v in wiz.sent("invokeOutpostClusterUpdate")],
                                 [c["id"] for c in clusters])

    def test_ensure_posts_role_arn_inside_aws_config(self):
        wiz = self._wiz(None)
        self.assertEqual(self._exit(wz.cmd_outpost_ensure, ["--name", "lab-x", "--role-arn", "arn:r"], wiz), 0)
        inp = wiz.sent("createOutpost")[0]["input"]
        self.assertEqual(inp["awsConfig"]["roleARN"], "arn:r")   # caps, nested — the capture's shape
        self.assertEqual(inp["allowedRegions"], ["us-east-1"])

    def test_resolve_outpost_ranks_lifecycle_tiers_and_ensure_recreates_deletable(self):
        dead = {"id": "o-dead", "name": "lab-x", "status": "UNINSTALLED", "allowedRegions": ["us-east-1"],
                "config": {"roleARN": "a"}, "clusters": []}
        for live_status in ("CONNECTED", "INITIALIZED", "INITIALIZING", "ERROR", "UNINSTALLING",
                            "PARTIALLY_UNINSTALLED"):
            live = {**dead, "id": "o-live", "status": live_status}
            wiz = FakeWiz(outposts={"nodes": [dead, live], "totalCount": 2})
            with mock.patch.object(_owner("_post"), "_post", wiz):
                self.assertEqual(wz._resolve_outpost("lab-x")["id"], "o-live")
        for status in wz._OUTPOST_DELETABLE:
            with self.subTest(status=status):
                wiz = self._wiz(status)
                wiz.fields["deleteOutpost"] = {"_stub": None}
                self.assertEqual(
                    self._exit(wz.cmd_outpost_ensure, ["--name", "lab-x", "--role-arn", "arn:r"], wiz), 0)
                self.assertEqual(self._mutations(wiz), ["deleteOutpost", "createOutpost"])
                self.assertEqual(wiz.sent("deleteOutpost"), [{"id": "o1"}])

    def test_delete_uninstalls_first_waits_then_deletes(self):
        # deleteOutpost on a live Outpost is a server-side internal error, so it is never attempted
        # first; an already-UNINSTALLED record skips the uninstall. A status already carrying UNINSTALL
        # takes no second uninstall — that call is the one that refuses. PARTIALLY_UNINSTALLED reaches
        # no deletable state and the lab-side verb leaves deleteOutpost to the nightly reaper: a solve
        # must not wait on a delete that may be refused, so it is state (1), never environment (3).
        both = ["uninstallOutpost", "deleteOutpost"]
        for status, after, want, code in [
            ("INITIALIZED", ["UNINSTALLING", "UNINSTALLED"], both, 0),
            ("CONNECTED", ["UNINSTALLED"], both, 0),
            ("UNINSTALLED", [], ["deleteOutpost"], 0),
            ("UNINSTALLATION_FAILED", [], ["deleteOutpost"], 0),
            ("UNINSTALLING", ["UNINSTALLED"], ["deleteOutpost"], 0),
            ("PARTIALLY_UNINSTALLED", [], ["deleteOutpost"], 0),
            ("INITIALIZED", ["PARTIALLY_UNINSTALLED"], both, 0),
            (None, [], [], 0),
        ]:
            with self.subTest(status=status):
                wiz = self._wiz(status, after=after)
                self.assertEqual(self._exit(wz.cmd_outpost_delete, ["--name", "lab-x"], wiz), code)
                self.assertEqual(self._mutations(wiz), want)
        # On _OUTPOST_STUCK, a refused deleteOutpost exits 1 (state, not 3) after attempting it once.
        for status, after, want in [
            ("PARTIALLY_UNINSTALLED", [], ["deleteOutpost"]),
            ("INITIALIZED", ["PARTIALLY_UNINSTALLED"], both),
        ]:
            with self.subTest(status=status, refused=True):
                wiz = self._wiz(status, after=after)
                wiz.fields["deleteOutpost"] = FakeWiz.error("cannot delete")
                self.assertEqual(self._exit(wz.cmd_outpost_delete, ["--name", "lab-x"], wiz), 1)
                self.assertEqual(self._mutations(wiz), want)
        # By id, an absent record is GONE: no uninstall is fired at it and no wait is spent on it.
        wiz = self._wiz("GONE")
        self.assertEqual(self._exit(wz.cmd_outpost_delete, ["--id", "o1"], wiz), 0)
        self.assertEqual(self._mutations(wiz), [])

    def test_delete_exits_0_when_uninstall_outlives_the_wait(self):
        # Best-effort: the EKS infra dies with the lease, so a stuck record must not fail the reaper.
        wiz = self._wiz("INITIALIZED", after=["UNINSTALLING"] * 40)
        self.assertEqual(self._exit(wz.cmd_outpost_delete, ["--name", "lab-x", "--timeout", "60"], wiz), 0)
        self.assertEqual(self._mutations(wiz), ["uninstallOutpost"])

    def test_status_does_not_report_gone_when_errors_accompany_response(self):
        for payload in (
            {"data": {"outpost": None}, "errors": [{"message": "resolver failed"}]},
            {"data": {"outpost": None, "viewer": {"id": "u1"}}, "errors": [{"message": "resolver failed"}]},
            {"data": {"outpost": {"id": "o1", "name": "lab-x", "status": None}},
             "errors": [{"message": "status resolver failed"}]},
        ):
            with self.subTest(payload=payload), \
                 mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("t", "dc", "tid")), \
                 mock.patch.object(_owner("_post"), "_post", return_value=payload), \
                 exits() as cm:
                wz._status("o1")
            self.assertEqual(cm.code, 3)
        with mock.patch.object(_owner("_api_full"), "_api_full",
                               return_value=({"outpost": None}, "tid", [{"message": "resolver failed"}])), \
             exits() as cm_full:
            wz._status("o1")
        self.assertEqual(cm_full.code, 3)


class OutpostConnectorBinding(unittest.TestCase):
    """Locks phase 2 of the Outpost deploy. The failure it guards has no lifecycle signal at all: a
    connector with no `outpost` still reaches CONNECTED, and its Outpost holds INITIALIZED with
    clusters null and errorCode null, so every status a check could read says success."""

    def _node(self, outpost=None):
        return {"id": "c1", "name": "lab-x-connector", "enabled": True, "status": "CONNECTED",
                "type": {"id": "aws"}, "outpost": outpost,
                "config": {"customerRoleARN": "arn:aws:iam::111111111111:role/WizAccess-Role"}}

    def _exit(self, fn, argv, node=None, outposts=None, api=None):
        return exit_code(fn, argv, find_connector=[node] if node else [], _resolve_outpost=outposts,
                         api=api or (lambda q, v: ({}, "tid")))

    # --session, because resolving "which Outpost should this be bound to" goes through the same
    # session stem the Outpost was named on.
    ARGS: typing.ClassVar = ["--account-id", "111111111111", "--require", "outpost-bound",
                             "--session", "x"]

    def test_unbound_connector_fails_despite_being_connected(self):
        self.assertEqual(self._exit(wz.cmd_connector_inspect, self.ARGS, self._node(None),
                                    {"id": "o1"}), 1)

    def test_bound_to_someone_elses_outpost_fails(self):
        # Two concurrent leases in one tenant: binding the neighbour's Outpost builds their cluster.
        self.assertEqual(self._exit(wz.cmd_connector_inspect, self.ARGS,
                                    self._node({"id": "o2", "name": "lab-y"}), {"id": "o1"}), 1)

    def test_bound_to_the_session_outpost_passes(self):
        self.assertEqual(self._exit(wz.cmd_connector_inspect, self.ARGS,
                                    self._node({"id": "o1", "name": "lab-x"}), {"id": "o1"}), 0)

    def test_explicit_outpost_id_needs_no_name_lookup(self):
        with mock.patch.object(_owner("_resolve_outpost"), "_resolve_outpost") as resolve:
            self.assertEqual(self._exit(wz.cmd_connector_inspect,
                                        [*self.ARGS, "--outpost-id", "o1"],
                                        self._node({"id": "o1", "name": "lab-x"})), 0)
        resolve.assert_not_called()

    def test_no_outpost_at_all_is_exit_1_not_an_error(self):
        # The learner skipped phase 1: a check, so 1 — never 2/3, which a lab would have to remap.
        self.assertEqual(self._exit(wz.cmd_connector_inspect, self.ARGS, self._node(None), None), 1)

    def test_outpost_id_without_scanner_role_is_exit_2(self):
        # Bound with no scanner role the connector converges and never scans a disk, so refuse to
        # create one rather than ship a lab that grades CONNECTED and scans nothing.
        self.assertEqual(self._exit(wz.cmd_connector_ensure,
                                    ["--account-id", "111111111111", "--outpost-id", "o1"]), 2)

    def test_scanner_role_without_outpost_id_is_exit_2(self):
        self.assertEqual(self._exit(wz.cmd_connector_ensure,
                                    ["--account-id", "111111111111", "--scanner-role-arn", "arn:s"]), 2)

    def test_create_payload_carries_all_three_auth_params(self):
        created = {"createConnector": {"connector": {"id": "c1", "name": "lab-x-connector",
                                                     "status": "INITIAL"}}}
        calls = []

        def api(query, variables):
            calls.append((query, variables))
            return created, "tid"
        self.assertEqual(self._exit(wz.cmd_connector_ensure,
                                    ["--account-id", "111111111111", "--session", "x",
                                     "--role-arn", "arn:r", "--outpost-id", "o1",
                                     "--scanner-role-arn", "arn:s"], api=api), 0)
        auth = calls[0][1]["input"]["authParams"]
        self.assertEqual(auth, {"customerRoleARN": "arn:r", "outpostId": "o1",
                                "diskAnalyzer": {"scanner": {"roleARN": "arn:s"}}})

    def test_ensure_binds_by_name_the_way_the_console_dropdown_does(self):
        created = {"createConnector": {"connector": {"id": "c1", "name": "lab-x-connector",
                                                     "status": "INITIAL"}}}
        calls = []

        def api(query, variables):
            calls.append((query, variables))
            return created, "tid"
        self.assertEqual(self._exit(wz.cmd_connector_ensure,
                                    ["--account-id", "111111111111", "--session", "x",
                                     "--outpost-name", "lab-x", "--scanner-role-arn", "arn:s"],
                                    outposts={"id": "o1"}, api=api), 0)
        self.assertEqual(calls[0][1]["input"]["authParams"]["outpostId"], "o1")

    def test_ensure_refuses_to_create_an_unbindable_connector(self):
        # Phase 1 never happened. Exit 3, not 1: this is a solve/setup path, and a connector created
        # unbound here would reach CONNECTED and quietly scan nothing.
        self.assertEqual(self._exit(wz.cmd_connector_ensure,
                                    ["--account-id", "111111111111", "--session", "x",
                                     "--outpost-name", "lab-x", "--scanner-role-arn", "arn:s"],
                                    outposts=None), 3)

    def test_ensure_is_a_no_op_when_already_bound_to_that_outpost(self):
        with mock.patch.object(_owner("find_connector"), "find_connector",
                               return_value=[self._node({"id": "o1", "name": "lab-x"})]), \
             mock.patch.object(_owner("api"), "api") as api, exits() as cm:
            call(wz.cmd_connector_ensure, ["--account-id", "111111111111", "--outpost-id", "o1",
                                     "--scanner-role-arn", "arn:s", "--role-arn",
                                     "arn:aws:iam::111111111111:role/WizAccess-Role"])
        self.assertEqual(cm.code, 0)
        api.assert_not_called()

    def test_ensure_binds_an_existing_unbound_connector(self):
        calls = []
        self.assertEqual(self._exit(wz.cmd_connector_ensure,
                                    ["--account-id", "111111111111", "--outpost-id", "o1",
                                     "--scanner-role-arn", "arn:s", "--role-arn", "arn:r"],
                                    self._node(None),
                                    api=lambda q, v: (calls.append((q, v)), ({}, "tid"))[1]), 0)
        patch = calls[0][1]["input"]["patch"]["authParams"]
        self.assertEqual(patch["outpostId"], "o1")
        self.assertEqual(patch["diskAnalyzer"], {"scanner": {"roleARN": "arn:s"}})

    def test_learner_named_connector_bound_to_this_sessions_outpost_survives_ensure(self):
        # In te-wiz-outpost-aws-201 the guide never tells the learner to name the connector `lab-<sid>`,
        # and solve_bind.sh runs `connector ensure --outpost-name lab-<sid>`: a non-`lab-` connector is
        # never foreign, so it is preserved (no-op when already bound, patched in place when unbound).
        learner_bound = {**self._node({"id": "o1", "name": "lab-x"}), "id": "lrn", "name": "aws-prod-conn"}
        argv = ["--account-id", "111111111111", "--session", "x", "--outpost-name", "lab-x",
                "--scanner-role-arn", "arn:s", "--role-arn",
                "arn:aws:iam::111111111111:role/WizAccess-Role"]
        with mock.patch.object(_owner("find_connector"), "find_connector", return_value=[learner_bound]), \
             mock.patch.object(_owner("_resolve_outpost"), "_resolve_outpost", return_value={"id": "o1"}), \
             mock.patch.object(_owner("api"), "api") as api, exits() as cm:
            call(wz.cmd_connector_ensure, argv)
        self.assertEqual(cm.code, 0)
        api.assert_not_called()
        # And when a foreign `lab-old-connector` sits beside the learner's connector, only the foreign
        # one is deleted and the learner's connector is kept.
        foreign = {**self._node({"id": "o-old", "name": "lab-old"}), "id": "old", "name": "lab-old-connector"}
        calls = []
        with mock.patch.object(_owner("find_connector"), "find_connector", return_value=[learner_bound, foreign]), \
             mock.patch.object(_owner("_resolve_outpost"), "_resolve_outpost", return_value={"id": "o1"}), \
             mock.patch.object(_owner("api"), "api", side_effect=lambda q, v: (calls.append((q, v)), ({}, "tid"))[1]), \
             exits() as cm:
            call(wz.cmd_connector_ensure, argv)
        self.assertEqual(cm.code, 0)
        self.assertEqual(calls, [(wz.DELETE, {"id": "old"})])


class ServiceAccountGrading(unittest.TestCase):
    """The on-the-fly wizcli credential is a CLI DEPLOYMENT (createCliDeployment) — createServiceAccount
    (type:CLI) is rejected live. Lock the delete-then-mint convergence, the WIZ_CLIENT_ID/SECRET emit
    (clientId from the deployment's SA, secret from the payload), and the exit contract."""

    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "x"}

    def _wiz(self, existing=False, cid="cidX", sec="secX"):
        return FakeWiz(
            deployments={"nodes": [{"id": "dep1", "name": "lab-x-cli", "type": "WIZ_CLI"}] if existing else []},
            createCliDeployment={"clientSecret": sec, "deployment": {
                "id": "dep2", "name": "lab-x-cli", "type": "WIZ_CLI",
                "object": {"serviceAccount": {"name": "lab-x-cli-deployment-u", "clientId": cid}}}},
            deleteCliDeployment={"id": "dep1"})

    def _run(self, fn, argv, wiz):
        out = io.StringIO()
        return exit_code(fn, argv, wiz=wiz, env=self.ENV, out=out), out.getvalue()

    def test_ensure_creates_and_emits_client_creds(self):
        code, out = self._run(wz.cmd_serviceaccount_ensure, [], self._wiz(existing=False))
        self.assertEqual(code, 0)
        self.assertIn("WIZ_CLIENT_ID=cidX", out)
        self.assertIn("WIZ_CLIENT_SECRET=secX", out)

    def test_ensure_deletes_existing_before_minting(self):
        # Both credential verbs: the secret is shown once, so an existing account is replaced and every
        # run emits credentials (SPEC.md §What `ensure` promises).
        wiz = self._wiz(existing=True)
        code, _ = self._run(wz.cmd_serviceaccount_ensure, [], wiz)
        self.assertEqual(code, 0)
        mutations = [f for f, _ in wiz.calls if f.startswith(("delete", "create"))]
        self.assertEqual(mutations, ["deleteCliDeployment", "createCliDeployment"])
        sa = {"id": "sa1", "name": "lab-x-sensor", "clientId": "cidS", "clientSecret": "secS"}
        wiz = FakeWiz(serviceAccounts={"nodes": [sa]}, createServiceAccount={"serviceAccount": sa})
        code, out = self._run(wz.cmd_sensor_ensure, [], wiz)
        self.assertEqual(code, 0)
        self.assertEqual([f for f, _ in wiz.calls if f.startswith(("delete", "create"))],
                         ["deleteServiceAccount", "createServiceAccount"])
        self.assertEqual(wiz.sent("deleteServiceAccount"), [{"id": "sa1"}])
        self.assertIn("WIZ_API_CLIENT_SECRET=secS", out)

    def test_ensure_missing_creds_is_environment_3(self):
        code, _ = self._run(wz.cmd_serviceaccount_ensure, [], self._wiz(existing=False, cid=None))
        self.assertEqual(code, 3)

    def test_delete_by_name_and_noop_when_absent(self):
        self.assertEqual(self._run(wz.cmd_serviceaccount_delete, [], self._wiz(existing=True))[0], 0)
        self.assertEqual(self._run(wz.cmd_serviceaccount_delete, [], self._wiz(existing=False))[0], 0)


    def test_delete_by_id_sends_the_id_as_a_variable(self):
        hostile = 'dep1" }) { id } } mutation { deleteTenant(input: { id: "t'
        wiz = self._wiz()
        code, _ = self._run(wz.cmd_serviceaccount_delete, ["--id", hostile], wiz)
        self.assertEqual(code, 0)
        self.assertEqual(wiz.sent("deleteCliDeployment"), [{"id": hostile}])
        self.assertNotIn(hostile, "".join(wiz.docs))


class MCPGrading(unittest.TestCase):
    """The Wiz MCP integration mints the agent's read-only account, and `clientSecret` is readable only
    in the create payload. Lock the scope list the call names, and the status a fresh one really has."""

    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "x"}
    SA: typing.ClassVar = {"clientId": "cidM", "clientSecret": "secM", "scopes": ["read:all"],
                           "type": "INTEGRATION"}

    def _wiz(self, status="INITIALIZING", existing=False):
        node = {"id": "int1", "name": "lab-x-mcp", "status": status}
        return FakeWiz(integrations={"nodes": [node] if existing else []},
                       createIntegration={"integration": {**node, "serviceAccount": self.SA}},
                       deleteIntegration={"_stub": None})

    def _run(self, fn, argv, wiz):
        out = io.StringIO()
        return exit_code(fn, argv, wiz=wiz, env=self.ENV, out=out), out.getvalue(), wiz

    def test_ensure_overrides_the_type_default_scopes_and_emits_the_credentials(self):
        """The WIZ_MCP default is 11 read scopes without read:vulnerabilities or
        read:ai_security_findings, and remote-MCP tool visibility is filtered by the account's
        permissions: on the default list the agent sees no tool rather than an error. Any list other
        than the default is refused unless overrideScopes says so."""
        code, out, wiz = self._run(wz.cmd_mcp_ensure, [], self._wiz())
        self.assertEqual(code, 0)
        self.assertIn("WIZ_CLIENT_ID=cidM", out)
        self.assertIn("WIZ_CLIENT_SECRET=secM", out)
        sent = wiz.sent("createIntegration")[0]["input"]
        self.assertEqual((sent["type"], sent["serviceAccountScopes"], sent["overrideScopes"]),
                         ("WIZ_MCP", ["read:all"], True))
        self.assertNotIn("serviceAccountExpiresAt", sent)

    def test_require_active_fails_a_fresh_integration_and_exists_passes_it(self):
        """createIntegration returns INITIALIZING and ACTIVE only follows first use, so a check
        requiring ACTIVE fails every freshly built lab while the environment is healthy."""
        self.assertEqual(self._run(wz.cmd_mcp_inspect, [], self._wiz(existing=True))[0], 0)
        self.assertEqual(self._run(wz.cmd_mcp_inspect, ["--require", "active"],
                                   self._wiz(existing=True))[0], 1)
        self.assertEqual(self._run(wz.cmd_mcp_inspect, ["--require", "active"],
                                   self._wiz(status="ACTIVE", existing=True))[0], 0)


class CredentialRecords(unittest.TestCase):
    """Every credential noun is a `Credential` record driven by `credential.ensure/inspect/delete`. Four
    hand-copied handler sets drifted in their stderr lines and label text while sending the same
    documents; the next credential noun is a record plus its documents, never a module of handlers, and
    this table is where its row goes. Each record: `ensure` on a present object sends
    [delete_mutation, create] in that order and emits exactly `emit_keys`; `inspect` absent -> 1,
    present -> 0; `delete --id` sends the id as a GraphQL variable, never spliced into the document."""

    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "x"}
    ROWS: typing.ClassVar = {
        "sensor": (wz.SENSOR_SA, EnsureContract.SA, {"createServiceAccount": {"serviceAccount": EnsureContract.SA}}),
        "apiaccount": (wz.API_ACCOUNT, InspectContract.API,
                       {"createServiceAccount": {"serviceAccount": InspectContract.API}}),
        "serviceaccount": (wz.CLI_DEPLOYMENT, EnsureContract.CLI["deployment"],
                           {"createCliDeployment": EnsureContract.CLI}),
        "mcp": (wz.MCP_INTEGRATION, InspectContract.MCP, {"createIntegration": EnsureContract.MCP}),
    }

    @staticmethod
    def _args(name, oid=None):
        return types.SimpleNamespace(session=None, name=name, require="exists", id=oid, scopes=None, expires_at=None)

    def _run(self, verb, cred, args, fields):
        out, wiz = io.StringIO(), FakeWiz(**fields)
        return exit_code(lambda _argv: verb(cred, args), [], wiz=wiz, env=self.ENV, out=out), out.getvalue(), wiz

    def test_out_file_keeps_the_secret_off_stdout(self):
        """The platform captures an exec's stdout into `instruqt lab logs`, so a caller that parses
        stdout for the pair publishes it to anyone with access to the lab — which is what
        te-code-juice-shop-101's provision_wizcli.sh and te-stack-trace-aws-101's setup_agent.sh both
        did. `--out-file` is the only way to take the value without logging it; without the flag
        stdout is unchanged, because that is the hand-run contract."""
        for noun in self.ROWS:
            self.assertEqual(wz.parse((noun, "ensure"), ["--out-file", "/tmp/x"]).out_file, "/tmp/x")
        cred, node, create = self.ROWS["apiaccount"]
        present = {cred.find_field: _conn(node), **create}
        id_key, secret_key = cred.emit_keys
        # Every $EXEC_OUTPUT shape a caller uses: set (an exec), empty (te-stack-trace-aws-101 blanks
        # it to keep the pair out of the exec's output attributes), and absent (a hand run).
        for label, extra in (("set", {"EXEC_OUTPUT": "<tmp>"}), ("empty", {"EXEC_OUTPUT": ""}), ("absent", {})):
            with self.subTest(exec_output=label), tempfile.TemporaryDirectory() as d:
                path = pathlib.Path(d) / "cli.env"
                args = self._args(node["name"])
                args.out_file = str(path)
                out = io.StringIO()
                env = {**self.ENV, **{k: (str(pathlib.Path(d) / "exec.out") if v == "<tmp>" else v)
                                      for k, v in extra.items()}}
                old_umask = os.umask(0o022)
                try:
                    code = exit_code(lambda _argv, a=args: wz.ensure(cred, a), [],
                                     wiz=FakeWiz(**present), env=env, out=out)
                finally:
                    os.umask(old_umask)
                self.assertEqual(code, 0)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                written, printed = path.read_text(), out.getvalue()
                self.assertRegex(written, rf"{secret_key}=\S+")      # the caller still gets the pair
                self.assertNotIn(written.split(f"{secret_key}=")[1].strip(), printed)
                self.assertIn(f"{id_key}=<redacted>", printed)       # the key still shows the verb ran
                path.chmod(0o644)
                self.assertEqual(exit_code(lambda _argv, a=args: wz.ensure(cred, a), [],
                                           wiz=FakeWiz(**present), env=env, out=io.StringIO()), 0)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                target = pathlib.Path(d) / "target.env"
                target.write_text("keep")
                link = pathlib.Path(d) / "link.env"
                link.symlink_to(target)
                args.out_file = str(link)
                with self.assertRaises(OSError):
                    exit_code(lambda _argv, a=args: wz.ensure(cred, a), [],
                              wiz=FakeWiz(**present), env=env, out=out)
                self.assertEqual(target.read_text(), "keep")

    def test_every_record_mints_deletes_and_emits_the_same_way(self):
        hostile = 'x" }) { id } } mutation { deleteTenant(input: { id: "t'
        for noun, (cred, node, create) in self.ROWS.items():
            with self.subTest(noun=noun):
                present, absent = {cred.find_field: _conn(node), **create}, {cred.find_field: _conn(), **create}
                create_field = FakeWiz._FIELD.match(cred.create_doc).group(1)
                code, out, wiz = self._run(wz.ensure, cred, self._args(node["name"]), present)
                self.assertEqual((code, _mutations(wiz)), (0, [cred.delete_mutation, create_field]))
                self.assertEqual([ln.split("=")[0] for ln in out.splitlines()], list(cred.emit_keys))
                self.assertEqual(self._run(wz.inspect, cred, self._args(node["name"]), absent)[0], 1)
                self.assertEqual(self._run(wz.inspect, cred, self._args(node["name"]), present)[0], 0)
                code, _, wiz = self._run(wz.delete, cred, self._args(None, oid=hostile), absent)
                self.assertEqual((code, wiz.sent(cred.delete_mutation)), (0, [{"id": hostile}]))
                self.assertNotIn(hostile, "".join(wiz.docs))
                self.assertIn(cred.sweep_type, wz._SWEEP_TYPES)


class CodeScanGrading(unittest.TestCase):
    """code-scan inspect grades the TENANT verdict (WARN_BY_POLICY exits 0 at the CLI, so the exit
    code can't tell a finding from a pass). Lock pass/fail and the bounded poll."""

    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "x"}

    def _wiz(self, seq):
        it = iter(seq)  # one node-or-None per successive cicdScans call

        def scans(variables):
            node = next(it)
            return {"nodes": [node] if node else [], "totalCount": 1 if node else 0}
        return FakeWiz(cicdScans=scans)

    def _node(self, state="DONE", verdict=None):
        return {"id": "c1", "status": {"state": state, "verdict": verdict}}

    def _exit(self, argv, wiz):
        with mock.patch.object(wz.time, "sleep", lambda *_: None):
            return exit_code(wz.cmd_codescan_inspect, argv, wiz=wiz, env=self.ENV)

    def test_pass_grades_the_verdict(self):
        for node, want in [(self._node(verdict="PASSED_BY_POLICY"), 0),
                           (self._node(verdict="FAILED_BY_POLICY"), 1),
                           (self._node(verdict="WARN_BY_POLICY"), 1),
                           (self._node(state="FAILURE"), 1),
                           (self._node(state="SKIPPED"), 1)]:
            with self.subTest(node=node), mock.patch.object(wz.time, "sleep") as slept:
                wiz = self._wiz([node])
                self.assertEqual(exit_code(wz.cmd_codescan_inspect, ["--require", "pass"], wiz=wiz, env=self.ENV), want)
                slept.assert_not_called()
                self.assertEqual(len(wiz.calls), 1)

    ENSURE_ARGV: typing.ClassVar = [
        "--repo", InspectContract.SLOT_REPO, "--ref", "main", "--name-suffix", "main",
        "--policy", "Default secrets policy", "--types", "secret,sast,iac",
    ]
    ENSURE_ROWS: typing.ClassVar = (
        ("already-published", ENSURE_ARGV,
         [{"id": "c1", "status": {"state": "DONE", "verdict": "FAILED_BY_POLICY"}}],
         False, True, (0, 0), 0, [], None, "SCAN_NAME=lab-x-main\nSCAN_VERDICT=FAILED_BY_POLICY\n"),
        ("file-and-live-no-mint", ENSURE_ARGV,
         [None, {"id": "c1", "status": {"state": "IN_PROGRESS", "verdict": None}},
          {"id": "c1", "status": {"state": "DONE", "verdict": "PASSED_BY_POLICY"}}],
         True, True, (0, 4), 0, [], ("cached-cid-val", "cached-secret-val"),
         "SCAN_NAME=lab-x-main\nSCAN_VERDICT=PASSED_BY_POLICY\n"),
        ("file-and-absent-mints", ENSURE_ARGV,
         [None, {"id": "c1", "status": {"state": "DONE", "verdict": "PASSED_BY_POLICY"}}],
         True, False, (0, 0), 0, ["createCliDeployment"], ("minted-cid-val", "minted-secret-val"),
         "SCAN_NAME=lab-x-main\nSCAN_VERDICT=PASSED_BY_POLICY\n"),
        ("no-file-and-absent-mints", ENSURE_ARGV,
         [None, {"id": "c1", "status": {"state": "DONE", "verdict": "WARN_BY_POLICY"}}],
         False, False, (0, 0), 0, ["createCliDeployment"], ("minted-cid-val", "minted-secret-val"),
         "SCAN_NAME=lab-x-main\nSCAN_VERDICT=WARN_BY_POLICY\n"),
        ("timeout", ENSURE_ARGV, [None] * 25, True, True, (0, 0), 1, [], None, ""),
        ("terminal-failure", ENSURE_ARGV,
         [None, {"id": "c1", "status": {"state": "FAILURE", "verdict": None}}],
         True, True, (0, 0), 1, [], None, ""),
        ("clone-fault", ENSURE_ARGV, [None], True, True, (128, 0), 3, [], None, ""),
        ("auth-fault", ENSURE_ARGV, [None], True, True, (0, 3), 3, [], None, ""),
        ("scan-fault", ENSURE_ARGV, [None], True, True, (0, 2), 3, [], None, ""),
        ("cli-oserror", ENSURE_ARGV, [None], True, True, FileNotFoundError("no git"), 3, [], None, ""),
        ("bad-flags", ["--repo", InspectContract.SLOT_REPO, "--ref", "main"], [], True, True, (0, 0), 2, [],
         None, ""),
    )

    def test_pass_polls_a_running_scan_to_its_verdict(self):
        seq = [self._node(state="IN_PROGRESS"), self._node(verdict="PASSED_BY_POLICY")]
        self.assertEqual(self._exit(["--require", "pass", "--interval", "0"], self._wiz(seq)), 0)
        for case, argv, scan_seq, has_file, has_cli, procs, want, want_mut, want_creds, want_out in self.ENSURE_ROWS:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as run_dir:
                exec_f = pathlib.Path(run_dir) / "exec.out"
                cli_file = pathlib.Path(run_dir) / "cli-lab-x.env"
                if has_file:
                    cli_file.write_text("WIZ_CLIENT_ID=cached-cid-val\nWIZ_CLIENT_SECRET=cached-secret-val\n")
                    cli_file.chmod(0o600)
                it = iter(scan_seq)
                wiz = FakeWiz(
                    cicdScans=lambda _v, it=it: (
                        {"nodes": [n] if (n := next(it, None)) else [], "totalCount": 1 if n else 0}
                    ),
                    deployments=_conn(InspectContract.DEPLOYMENT) if has_cli else _conn(),
                    createCliDeployment={
                        "clientSecret": "minted-secret-val",
                        "deployment": {
                            "id": "dep2", "name": "lab-x-cli", "type": "WIZ_CLI",
                            "object": {"serviceAccount": {"clientId": "minted-cid-val"}},
                        },
                    },
                )
                sub_calls = []

                def fake_run(cmd, *, procs=procs, sub_calls=sub_calls, **kw):
                    sub_calls.append((list(cmd), dict(kw.get("env") or {})))
                    if isinstance(procs, Exception):
                        raise procs
                    rc = procs[min(len(sub_calls) - 1, len(procs) - 1)]
                    return _proc(rc, "", "boom" if rc else "")

                out, err = io.StringIO(), io.StringIO()
                env = {**self.ENV, "EXEC_OUTPUT": str(exec_f), "RUN_LAB_DIR": run_dir}
                with mock.patch.object(wz.time, "sleep", lambda *_: None), \
                     mock.patch.object(wz.subprocess, "run", side_effect=fake_run):
                    code = exit_code(wz.cmd_codescan_ensure, argv, wiz=wiz, env=env, out=out, err=err)
                self.assertEqual(code, want)
                self.assertEqual(_mutations(wiz), want_mut)
                if want_out:
                    self.assertIn(want_out, out.getvalue())
                    self.assertEqual(exec_f.read_text(), want_out)
                for leak in ("minted-secret-val", "minted-cid-val", "cached-secret-val", "cached-cid-val"):
                    self.assertNotIn(leak, out.getvalue() + err.getvalue())
                if case == "already-published":
                    self.assertEqual(sub_calls, [])
                if want_creds:
                    self.assertEqual(cli_file.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(len(sub_calls), 2)
                    self.assertEqual(sub_calls[0][0][:6],
                                     ["git", "clone", "--depth", "1", "--branch", "main"])
                    self.assertEqual(sub_calls[1][0], [
                        "wizcli", "scan", "dir", ".", "--types", "secret,sast,iac",
                        "--policies", "Default secrets policy",
                        "--tags", "session=lab-x-main", "--name", "lab-x-main",
                    ])
                    self.assertEqual(sub_calls[1][1].get("WIZ_CLIENT_ID"), want_creds[0])
                    self.assertEqual(sub_calls[1][1].get("WIZ_CLIENT_SECRET"), want_creds[1])


class PolicyGrading(unittest.TestCase):
    """policy ensure builds a BLOCK/CLI IaC policy scoped to the live-resolved Dockerfile control.
    Lock idempotency, the input shape (enforcement + single-rule scope), and the exit contract."""

    ENV: typing.ClassVar = {"INSTRUQT_SESSION_ID": "x"}
    CTL: typing.ClassVar = [{"id": "ctl-1", "name": "Last User Is 'root'", "severity": "HIGH"}]
    LIVE: typing.ClassVar = {"id": "pol-1", "name": "block-root",
                             "params": {"severityThreshold": "HIGH", "countThreshold": 1,
                                        "cloudConfigurationRules": [{"id": "ctl-1"}]}}

    def _wiz(self, existing=False, control=None, created_id="pol-1"):
        control = self.CTL if control is None else control
        return FakeWiz(
            cicdScanPolicies={"nodes": [self.LIVE] if existing else []},
            cloudConfigurationRules={"nodes": control},
            createCICDScanPolicy={"scanPolicy": {"id": created_id, "name": "block-root"} if created_id else {}},
            deleteCICDScanPolicy={"id": "pol-1"})

    def _exit(self, fn, argv, wiz):
        return exit_code(fn, argv, wiz=wiz, env=self.ENV)

    def test_ensure_leaves_a_matching_fixture_and_refuses_a_differing_one(self):
        # A shared tenant fixture other labs grade against changes deliberately, never under a solve:
        # flags that match or were not named exit 0 with no mutation; a differing flag is 3, no mutation.
        for argv, want in [(["--name", "block-root"], 0),
                           (["--name", "block-root", "--severity", "HIGH", "--count-threshold", "1",
                             "--rule-id", "ctl-1"], 0),
                           (["--name", "block-root", "--count-threshold", "2"], 3),
                           (["--name", "block-root", "--severity", "CRITICAL"], 3),
                           (["--name", "block-root", "--rule-id", "ctl-9"], 3)]:
            with self.subTest(argv=argv):
                wiz = self._wiz(existing=True)
                self.assertEqual(self._exit(wz.cmd_policy_ensure, argv, wiz), want)
                self.assertEqual([f for f, _ in wiz.calls if f.startswith(("create", "update", "delete"))], [])

    def test_ensure_creates_scoped_block_cli_policy(self):
        wiz = self._wiz(existing=False)
        self.assertEqual(self._exit(wz.cmd_policy_ensure, ["--name", "block-root"], wiz), 0)
        inp = wiz.sent("createCICDScanPolicy")[0]["input"]
        self.assertEqual(inp["policyLifecycleEnforcements"],
                         [{"enforcementMethod": "BLOCK", "deploymentLifecycle": "CLI"}])
        self.assertEqual(inp["iacParams"]["cloudConfigurationRules"], ["ctl-1"])
        self.assertEqual(inp["iacParams"]["severityThreshold"], "HIGH")
        self.assertEqual(inp["iacParams"]["countThreshold"], 1)  # 0 is rejected live
        self.assertFalse(inp["default"])

    def test_ensure_control_absent_is_environment_3(self):
        self.assertEqual(self._exit(wz.cmd_policy_ensure, ["--name", "b"], self._wiz(existing=False, control=[])), 3)

    def test_ensure_refuses_a_control_that_is_not_the_documented_one(self):
        # `search` is a server-side contains. Scoping the policy to whatever it returned first built a
        # fixture that blocks on another condition while the lab still tells the learner to fix USER.
        other = [{"id": "ctl-9", "name": "Last User Is Not Declared", "severity": "HIGH"}]
        self.assertEqual(self._exit(wz.cmd_policy_ensure, ["--name", "b"], self._wiz(False, control=other)), 3)

    def test_ensure_refuses_two_controls_with_the_documented_name(self):
        dupes = [dict(self.CTL[0]), {"id": "ctl-2", "name": "Last User Is 'root'", "severity": "HIGH"}]
        self.assertEqual(self._exit(wz.cmd_policy_ensure, ["--name", "b"], self._wiz(False, control=dupes)), 3)

    def test_rule_id_override_scopes_without_a_lookup(self):
        wiz = self._wiz(existing=False, control=[])
        argv = ["--name", "block-root", "--rule-id", "ctl-chosen"]
        self.assertEqual(self._exit(wz.cmd_policy_ensure, argv, wiz), 0)
        created = wiz.sent("createCICDScanPolicy")[0]["input"]
        self.assertEqual(created["iacParams"]["cloudConfigurationRules"], ["ctl-chosen"])
        self.assertEqual(wiz.sent("cloudConfigurationRules"), [])

    def test_ensure_create_no_id_is_environment_3(self):
        wiz = self._wiz(existing=False, created_id=None)
        self.assertEqual(self._exit(wz.cmd_policy_ensure, ["--name", "b"], wiz), 3)

    def test_delete_found_and_noop_when_absent(self):
        self.assertEqual(self._exit(wz.cmd_policy_delete, ["--name", "block-root"], self._wiz(existing=True)), 0)
        self.assertEqual(self._exit(wz.cmd_policy_delete, ["--name", "block-root"], self._wiz(existing=False)), 0)


class RunnerFloor(unittest.TestCase):
    """`session verify --min-runner` turns a lab's floor comment into something that fails."""

    def _verify(self, args, env):
        with mock.patch.dict(wz.os.environ, env, clear=False), \
             mock.patch.object(_owner("token_and_dc"), "token_and_dc", return_value=("tok", "dc", "tid")), \
             mock.patch.object(_owner("api"), "api", return_value=({"connectors": {"totalCount": 0}}, "tid")), \
             contextlib.redirect_stdout(io.StringIO()) as out, \
             contextlib.redirect_stderr(io.StringIO()) as err, \
             exits() as cm:
            call(wz.cmd_session_verify, args)
        return cm.code, out.getvalue(), err.getvalue()

    def test_version_compares_as_ints_not_lexicographically(self):
        # The whole point: "v0.1.9" > "v0.1.36" as strings, so a floor of v0.1.29 would pass on v0.1.9.
        self.assertLess(wz._version("v0.1.9"), wz._version("v0.1.36"))
        self.assertEqual(wz._version("v0.1.36"), (0, 1, 36))
        self.assertIsNone(wz._version("latest"))

    def test_a_pin_at_or_above_the_floor_passes(self):
        for tag in ("v0.1.29", "v0.1.37"):
            code, _out, _err = self._verify(["--min-runner", "v0.1.29"], {"TE_RUNNER_TAG": tag})
            self.assertEqual(code, 0, tag)

    def test_a_pin_below_the_floor_is_an_invocation_error_not_a_learner_failure(self):
        # 2, so a validator reads FAIL (the lab's own pin is wrong) rather than INCONCLUSIVE.
        code, _out, err = self._verify(["--min-runner", "v0.1.33"], {"TE_RUNNER_TAG": "v0.1.29"})
        self.assertEqual(code, 2)
        self.assertIn("below this lab's floor", err)

    def test_the_floor_is_checked_before_any_credential_is_spent(self):
        with mock.patch.dict(wz.os.environ, {"TE_RUNNER_TAG": "v0.1.29"}, clear=False), \
             mock.patch.object(_owner("token_and_dc"), "token_and_dc") as tok, \
             contextlib.redirect_stderr(io.StringIO()), exits() as cm:
            call(wz.cmd_session_verify, ["--min-runner", "v0.1.33"])
        self.assertEqual(cm.code, 2)
        tok.assert_not_called()

    def test_a_runner_that_cannot_name_itself_is_environment_never_a_pass(self):
        code, _out, err = self._verify(["--min-runner", "v0.1.29"], {"TE_RUNNER_TAG": ""})
        self.assertEqual(code, 3)
        self.assertIn("unknowable", err)

    def test_a_floor_that_is_not_a_version_is_an_invocation_error(self):
        code, _out, _err = self._verify(["--min-runner", "latest"], {"TE_RUNNER_TAG": "v0.1.37"})
        self.assertEqual(code, 2)

    def test_no_floor_flag_leaves_verify_unchanged(self):
        code, out, _err = self._verify([], {"TE_RUNNER_TAG": "v0.1.37", "TE_RUNNER_REV": "deadbeefcafe"})
        self.assertEqual(code, 0)
        # Check 1's line is the only record of what a play actually ran.
        self.assertIn("runner=v0.1.37@deadbee", out)

    def test_identity_falls_back_to_pid_1_when_the_shell_env_was_scrubbed(self):
        # sshd's sessions carry none of the image's ENV, so a validator over the tailnet would fail
        # every floor as exit 3 without this.
        environ = b"PATH=/usr/bin\x00TE_RUNNER_TAG=v0.1.38\x00TE_RUNNER_REV=abc1234\x00"
        with mock.patch.dict(wz.os.environ, {"TE_RUNNER_TAG": "", "TE_RUNNER_REV": ""}, clear=False), \
             mock.patch.object(wz.pathlib.Path, "read_bytes", lambda self: environ):
            self.assertEqual(wz._runner_id(), ("v0.1.38", "abc1234"))

    def test_the_shell_env_wins_over_pid_1(self):
        with mock.patch.dict(wz.os.environ, {"TE_RUNNER_TAG": "v0.1.40", "TE_RUNNER_REV": "dd"}), \
             mock.patch.object(wz.pathlib.Path, "read_bytes",
                               lambda self: b"TE_RUNNER_TAG=v0.1.1\x00"):
            self.assertEqual(wz._runner_id(), ("v0.1.40", "dd"))

    def test_no_pid_1_to_read_is_an_absent_identity_not_a_crash(self):
        with mock.patch.dict(wz.os.environ, {"TE_RUNNER_TAG": "", "TE_RUNNER_REV": ""}, clear=False), \
             mock.patch.object(wz.pathlib.Path, "read_bytes",
                               lambda self: (_ for _ in ()).throw(OSError("no /proc"))):
            self.assertEqual(wz._runner_id(), ("", ""))

    def test_an_unidentified_runner_still_verifies_without_the_flag(self):
        code, out, _err = self._verify([], {"TE_RUNNER_TAG": "", "TE_RUNNER_REV": ""})
        self.assertEqual(code, 0)
        self.assertIn("runner=unknown", out)



class PullRequestVerbs(unittest.TestCase):
    def test_branch_push_no_dir(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), exits() as cm:
            call(wz.cmd_branch_push, ["--repo", "org/repo", "--branch", "foo"])
        self.assertEqual(cm.code, 2)

    def test_branch_push(self):
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stderr="")) as run, \
             mock.patch("wizlab.codelab._gh_token", return_value="tok"), \
             contextlib.redirect_stdout(io.StringIO()), exits() as cm:
            call(wz.cmd_branch_push, ["--repo", "org/repo", "--branch", "foo", "--dir", "/tmp"])
        self.assertEqual(cm.code, 0)
        run.assert_called_once()

    def test_pullrequest_comment(self):
        with mock.patch("wizlab.codelab._gh", side_effect=[(201, {})]), \
             contextlib.redirect_stdout(io.StringIO()), exits() as cm:
            call(wz.cmd_pullrequest_comment, ["--repo", "org/repo", "--number", "1", "--add", "test"])
        self.assertEqual(cm.code, 0)

if __name__ == "__main__":
    unittest.main(verbosity=2)
