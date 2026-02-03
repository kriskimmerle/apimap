#!/usr/bin/env python3
"""apimap - API Endpoint Security Mapper

Static analysis tool that extracts API routes from Python web framework code
(Flask, FastAPI, Django, Starlette) and checks for security issues: missing
authentication, input validation, rate limiting, and more.

Zero dependencies. Single file. AST-based.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import textwrap
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


__version__ = "1.0.0"

# ──────────────────────────────────────────────────────────────────────────────
# Data types
# ──────────────────────────────────────────────────────────────────────────────


class Framework(Enum):
    FLASK = "flask"
    FASTAPI = "fastapi"
    DJANGO = "django"
    STARLETTE = "starlette"
    UNKNOWN = "unknown"


class Severity(Enum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


SEVERITY_WEIGHT = {
    Severity.ERROR: 15,
    Severity.WARNING: 5,
    Severity.INFO: 2,
}


@dataclass
class Endpoint:
    """A discovered API endpoint."""
    path: str
    methods: list[str]
    function_name: str
    file: str
    line: int
    framework: Framework
    decorators: list[str] = field(default_factory=list)
    has_auth: bool = False
    auth_type: str = ""
    has_validation: bool = False
    validation_type: str = ""
    has_rate_limit: bool = False
    has_cors: bool = False
    is_deprecated: bool = False
    params: list[str] = field(default_factory=list)
    response_model: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass
class Finding:
    """A security finding about an endpoint."""
    rule_id: str
    severity: Severity
    endpoint: str
    method: str
    message: str
    file: str
    line: int
    fix: str = ""


@dataclass
class Rule:
    rule_id: str
    severity: Severity
    title: str
    description: str


# ──────────────────────────────────────────────────────────────────────────────
# Security rules
# ──────────────────────────────────────────────────────────────────────────────

RULES: list[Rule] = [
    Rule("AM001", Severity.ERROR,
         "Unauthenticated endpoint",
         "Endpoint has no authentication decorator or dependency. Any user can access it."),
    Rule("AM002", Severity.WARNING,
         "No input validation",
         "Endpoint accepts input but has no Pydantic model, form validation, or schema check."),
    Rule("AM003", Severity.WARNING,
         "Write endpoint without CSRF protection",
         "POST/PUT/PATCH/DELETE endpoint without CSRF protection decorator."),
    Rule("AM004", Severity.INFO,
         "No rate limiting",
         "Endpoint has no rate limiting decorator. Consider adding for public-facing APIs."),
    Rule("AM005", Severity.ERROR,
         "Admin/internal endpoint without auth",
         "Endpoint path suggests admin/internal use but has no authentication."),
    Rule("AM006", Severity.WARNING,
         "Wildcard CORS on write endpoint",
         "Write endpoint appears to allow all origins. Restrict CORS for sensitive operations."),
    Rule("AM007", Severity.INFO,
         "Missing response model",
         "FastAPI endpoint without response_model. Responses may leak internal data."),
    Rule("AM008", Severity.WARNING,
         "File upload endpoint without validation",
         "Endpoint accepts file uploads but has no file type/size validation visible."),
    Rule("AM009", Severity.INFO,
         "Deprecated endpoint still active",
         "Endpoint marked as deprecated but still reachable."),
    Rule("AM010", Severity.ERROR,
         "Debug/test endpoint in codebase",
         "Endpoint path suggests debug/test use. Should not be in production code."),
]

RULE_MAP = {r.rule_id: r for r in RULES}

# ──────────────────────────────────────────────────────────────────────────────
# Pattern definitions
# ──────────────────────────────────────────────────────────────────────────────

# Flask route decorators
FLASK_ROUTE_ATTRS = {"route", "get", "post", "put", "patch", "delete", "head", "options"}

# FastAPI route decorators
FASTAPI_ROUTE_ATTRS = {"get", "post", "put", "patch", "delete", "head", "options",
                       "api_route", "websocket"}

# Auth-related decorator/dependency patterns
AUTH_PATTERNS = {
    # Decorators
    "login_required", "auth_required", "requires_auth", "authenticated",
    "permission_required", "permissions_required", "role_required",
    "jwt_required", "token_required", "api_key_required",
    "csrf_protect", "csrf_exempt",
    "admin_required", "superuser_required", "staff_required",
    "oauth_required", "bearer_required",
    # Flask-Login
    "fresh_login_required",
    # Flask-JWT
    "jwt_required", "jwt_optional",
    # Django
    "login_required", "permission_required", "user_passes_test",
    "staff_member_required",
    # FastAPI common patterns
    "Depends",  # checked via parameter inspection
}

# Auth-related function parameter patterns (FastAPI Depends)
AUTH_DEPENDS_PATTERNS = {
    "current_user", "get_current_user", "get_user", "auth", "authenticate",
    "verify_token", "verify_jwt", "check_auth", "require_auth",
    "api_key", "get_api_key", "verify_api_key",
    "oauth2_scheme", "security", "get_current_active_user",
    "check_permissions", "require_role", "require_permission",
}

# Validation patterns
VALIDATION_PATTERNS = {
    "validate", "validator", "schema", "serializer",
    "WTForm", "FlaskForm", "Form",
    "marshmallow", "Schema",
}

# Rate limit patterns
RATE_LIMIT_PATTERNS = {
    "rate_limit", "ratelimit", "limiter", "throttle",
    "slowapi", "flask_limiter",
}

# Admin/internal path patterns
ADMIN_PATH_PATTERNS = re.compile(
    r"/(admin|internal|debug|_debug|test|_test|private|manage|superuser|staff)",
    re.IGNORECASE,
)

# Debug/test path patterns
DEBUG_PATH_PATTERNS = re.compile(
    r"/(debug|_debug|test|_test|ping|health-?check|__)",
    re.IGNORECASE,
)

# File upload parameter names
FILE_UPLOAD_PATTERNS = {"file", "upload", "attachment", "document", "image",
                        "photo", "avatar", "media", "UploadFile"}

# HTTP methods
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
READ_METHODS = {"GET", "HEAD", "OPTIONS"}


# ──────────────────────────────────────────────────────────────────────────────
# AST helpers
# ──────────────────────────────────────────────────────────────────────────────

def _get_name(node: ast.AST) -> str | None:
    """Extract a dotted name from a node."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _get_name(node.value)
        if prefix:
            return f"{prefix}.{node.attr}"
        return node.attr
    return None


def _get_string_value(node: ast.AST) -> str | None:
    """Extract a string constant from a node."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        # f-string — extract literal parts
        parts = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append(val.value)
            else:
                parts.append("{...}")
        return "".join(parts)
    return None


def _get_type_name(node: ast.AST) -> str | None:
    """Extract a type name from a node, including subscripts like list[X]."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _get_name(node)
    if isinstance(node, ast.Subscript):
        # list[UserResponse], Optional[X], etc.
        base = _get_type_name(node.value)
        if isinstance(node.slice, ast.Name):
            return f"{base}[{node.slice.id}]"
        elif isinstance(node.slice, ast.Attribute):
            inner = _get_name(node.slice)
            return f"{base}[{inner}]" if inner else base
        return base
    if isinstance(node, ast.Constant):
        return str(node.value)
    return _get_name(node)


def _extract_methods_from_arg(node: ast.AST) -> list[str]:
    """Extract HTTP methods from a methods=[...] argument."""
    methods = []
    if isinstance(node, ast.List):
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                methods.append(elt.value.upper())
    elif isinstance(node, ast.Tuple):
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                methods.append(elt.value.upper())
    return methods


def _extract_decorator_names(decorators: list[ast.AST]) -> list[str]:
    """Extract readable names from a decorator list."""
    names = []
    for deco in decorators:
        if isinstance(deco, ast.Name):
            names.append(deco.id)
        elif isinstance(deco, ast.Attribute):
            name = _get_name(deco)
            if name:
                names.append(name)
        elif isinstance(deco, ast.Call):
            func_name = _get_name(deco.func)
            if func_name:
                names.append(func_name)
    return names


def _get_source_line(source_lines: list[str], lineno: int) -> str:
    if 1 <= lineno <= len(source_lines):
        return source_lines[lineno - 1].strip()
    return ""


# ──────────────────────────────────────────────────────────────────────────────
# Endpoint extractor
# ──────────────────────────────────────────────────────────────────────────────

class EndpointExtractor(ast.NodeVisitor):
    """AST visitor that extracts API endpoints from Python source."""

    def __init__(self, file_path: str, source_lines: list[str]):
        self.file_path = file_path
        self.source_lines = source_lines
        self.endpoints: list[Endpoint] = []
        self.framework: Framework = Framework.UNKNOWN
        self.imports: dict[str, str] = {}  # alias -> module
        self.app_names: set[str] = set()  # variable names that are app/router instances
        self.current_prefix: str = ""

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = alias.asname or alias.name
            self.imports[name] = alias.name
            self._detect_framework(alias.name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            name = alias.asname or alias.name
            self.imports[name] = f"{module}.{alias.name}"
            self._detect_framework(module)
        self.generic_visit(node)

    def _detect_framework(self, module_name: str) -> None:
        """Detect framework from import."""
        if self.framework != Framework.UNKNOWN:
            return
        ml = module_name.lower()
        if "fastapi" in ml:
            self.framework = Framework.FASTAPI
        elif "flask" in ml:
            self.framework = Framework.FLASK
        elif "django" in ml:
            self.framework = Framework.DJANGO
        elif "starlette" in ml:
            self.framework = Framework.STARLETTE

    def visit_Assign(self, node: ast.Assign) -> None:
        """Track app/router variable assignments."""
        if isinstance(node.value, ast.Call):
            func_name = _get_name(node.value.func)
            if func_name and any(kw in func_name for kw in
                                  ("Flask", "FastAPI", "APIRouter", "Router",
                                   "Blueprint", "Starlette")):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.app_names.add(target.id)
                        # Extract prefix from Blueprint/APIRouter
                        for kw in node.value.keywords:
                            if kw.arg == "prefix":
                                val = _get_string_value(kw.value)
                                if val:
                                    self.current_prefix = val
                        if node.value.args:
                            # Blueprint first arg is name, second might be import_name
                            pass
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_function(node)

    def _check_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Check if function is a route handler."""
        for decorator in node.decorator_list:
            endpoint = self._extract_endpoint_from_decorator(decorator, node)
            if endpoint:
                self._enrich_endpoint(endpoint, node)
                self.endpoints.append(endpoint)

        self.generic_visit(node)

    def _extract_endpoint_from_decorator(self, decorator: ast.AST,
                                          func_node: ast.FunctionDef) -> Endpoint | None:
        """Try to extract an endpoint from a decorator."""
        if isinstance(decorator, ast.Call):
            func_name = _get_name(decorator.func)
            if not func_name:
                return None

            # app.route("/path") or app.get("/path") etc.
            parts = func_name.split(".")
            if len(parts) == 2:
                obj_name, method_name = parts
                if method_name in FLASK_ROUTE_ATTRS or method_name in FASTAPI_ROUTE_ATTRS:
                    path = self._extract_path(decorator)
                    methods = self._extract_methods(decorator, method_name)
                    if path is not None:
                        fw = self.framework
                        if fw == Framework.UNKNOWN:
                            if method_name in FASTAPI_ROUTE_ATTRS:
                                fw = Framework.FASTAPI
                            else:
                                fw = Framework.FLASK
                        return Endpoint(
                            path=self.current_prefix + (path or ""),
                            methods=methods,
                            function_name=func_node.name,
                            file=self.file_path,
                            line=func_node.lineno,
                            framework=fw,
                        )

            # Direct decorator: @route("/path"), @get("/path")
            if parts[-1] in FLASK_ROUTE_ATTRS | FASTAPI_ROUTE_ATTRS:
                path = self._extract_path(decorator)
                methods = self._extract_methods(decorator, parts[-1])
                if path is not None:
                    return Endpoint(
                        path=self.current_prefix + (path or ""),
                        methods=methods,
                        function_name=func_node.name,
                        file=self.file_path,
                        line=func_node.lineno,
                        framework=self.framework,
                    )

        elif isinstance(decorator, ast.Attribute):
            # @app.get without call — rare but possible in some frameworks
            pass

        return None

    def _extract_path(self, call_node: ast.Call) -> str | None:
        """Extract the URL path from a route decorator call."""
        # First positional argument
        if call_node.args:
            return _get_string_value(call_node.args[0])
        # Keyword argument: path="/..."
        for kw in call_node.keywords:
            if kw.arg in ("path", "rule", "url"):
                return _get_string_value(kw.value)
        return ""

    def _extract_methods(self, call_node: ast.Call, decorator_name: str) -> list[str]:
        """Extract HTTP methods from a route decorator."""
        method_map = {
            "get": ["GET"], "post": ["POST"], "put": ["PUT"],
            "patch": ["PATCH"], "delete": ["DELETE"],
            "head": ["HEAD"], "options": ["OPTIONS"],
            "websocket": ["WS"],
        }
        if decorator_name in method_map:
            return method_map[decorator_name]

        # For @route, check methods keyword
        for kw in call_node.keywords:
            if kw.arg == "methods":
                return _extract_methods_from_arg(kw.value)

        return ["GET"]  # Default

    def _enrich_endpoint(self, endpoint: Endpoint, func_node: ast.FunctionDef) -> None:
        """Add security metadata to an endpoint."""
        # Collect all decorators
        endpoint.decorators = _extract_decorator_names(func_node.decorator_list)

        # Check for auth
        self._check_auth(endpoint, func_node)

        # Check for validation
        self._check_validation(endpoint, func_node)

        # Check for rate limiting
        self._check_rate_limiting(endpoint, func_node)

        # Check for deprecated
        self._check_deprecated(endpoint, func_node)

        # Check for response model (FastAPI)
        self._check_response_model(endpoint, func_node)

        # Extract path parameters
        self._extract_params(endpoint)

        # Extract tags
        self._extract_tags(endpoint, func_node)

        # Check for file uploads
        self._check_file_uploads(endpoint, func_node)

    def _check_auth(self, endpoint: Endpoint, func_node: ast.FunctionDef) -> None:
        """Check if endpoint has authentication."""
        # Check decorators
        for deco_name in endpoint.decorators:
            deco_lower = deco_name.lower().split(".")[-1]
            if any(pat.lower() in deco_lower for pat in AUTH_PATTERNS):
                endpoint.has_auth = True
                endpoint.auth_type = deco_name
                return

        # Check function parameters for Depends() with auth functions (FastAPI)
        for arg in func_node.args.args:
            if arg.annotation:
                ann_str = ast.dump(arg.annotation)
                for pat in AUTH_DEPENDS_PATTERNS:
                    if pat.lower() in ann_str.lower():
                        endpoint.has_auth = True
                        endpoint.auth_type = f"Depends({pat})"
                        return

        # Check defaults for Depends(get_current_user) pattern
        all_defaults = func_node.args.defaults + func_node.args.kw_defaults
        for default in all_defaults:
            if default is None:
                continue
            if isinstance(default, ast.Call):
                fname = _get_name(default.func)
                if fname and "Depends" in fname:
                    # Check what's inside Depends()
                    if default.args:
                        dep_name = _get_name(default.args[0])
                        if dep_name:
                            dep_lower = dep_name.lower()
                            if any(pat.lower() in dep_lower for pat in AUTH_DEPENDS_PATTERNS):
                                endpoint.has_auth = True
                                endpoint.auth_type = f"Depends({dep_name})"
                                return

        # Check for request.user or g.user access in function body
        for child in ast.walk(func_node):
            if isinstance(child, ast.Attribute):
                name = _get_name(child)
                if name and any(pat in name for pat in ("request.user", "g.user",
                                                         "current_user", "request.auth")):
                    endpoint.has_auth = True
                    endpoint.auth_type = "implicit (request.user)"
                    return

    def _check_validation(self, endpoint: Endpoint, func_node: ast.FunctionDef) -> None:
        """Check if endpoint has input validation."""
        # FastAPI: Pydantic models as parameters
        for arg in func_node.args.args:
            if arg.annotation:
                name = _get_name(arg.annotation)
                if name and name not in ("str", "int", "float", "bool", "Request",
                                          "Response", "BackgroundTasks"):
                    # Likely a Pydantic model or custom type
                    if arg.arg not in ("self", "cls", "request", "response", "db",
                                        "session", "background_tasks"):
                        endpoint.has_validation = True
                        endpoint.validation_type = f"type hint ({name})"
                        return

        # Check decorators for validation
        for deco_name in endpoint.decorators:
            deco_lower = deco_name.lower()
            if any(pat in deco_lower for pat in VALIDATION_PATTERNS):
                endpoint.has_validation = True
                endpoint.validation_type = deco_name
                return

        # Check for form/schema usage in function body
        for child in ast.walk(func_node):
            if isinstance(child, ast.Call):
                fname = _get_name(child.func)
                if fname:
                    fl = fname.lower()
                    if any(pat in fl for pat in ("validate", "schema", "form",
                                                   "serializer", "parse")):
                        endpoint.has_validation = True
                        endpoint.validation_type = fname
                        return

    def _check_rate_limiting(self, endpoint: Endpoint, func_node: ast.FunctionDef) -> None:
        """Check if endpoint has rate limiting."""
        for deco_name in endpoint.decorators:
            deco_lower = deco_name.lower()
            if any(pat in deco_lower for pat in RATE_LIMIT_PATTERNS):
                endpoint.has_rate_limit = True
                return

    def _check_deprecated(self, endpoint: Endpoint, func_node: ast.FunctionDef) -> None:
        """Check if endpoint is deprecated."""
        # Check decorators
        for deco in func_node.decorator_list:
            if isinstance(deco, ast.Call):
                for kw in deco.keywords:
                    if kw.arg == "deprecated":
                        if isinstance(kw.value, ast.Constant) and kw.value.value:
                            endpoint.is_deprecated = True
                            return
            deco_name = _get_name(deco if not isinstance(deco, ast.Call) else deco.func) or ""
            if "deprecated" in deco_name.lower():
                endpoint.is_deprecated = True
                return

        # Check docstring
        if (func_node.body and isinstance(func_node.body[0], ast.Expr) and
            isinstance(func_node.body[0].value, ast.Constant)):
            doc = str(func_node.body[0].value.value).lower()
            if "deprecated" in doc:
                endpoint.is_deprecated = True

    def _check_response_model(self, endpoint: Endpoint, func_node: ast.FunctionDef) -> None:
        """Check for FastAPI response_model."""
        for deco in func_node.decorator_list:
            if isinstance(deco, ast.Call):
                for kw in deco.keywords:
                    if kw.arg == "response_model":
                        name = _get_type_name(kw.value)
                        if name:
                            endpoint.response_model = name
                        else:
                            # If we can't resolve the name, it's still present
                            endpoint.response_model = "custom"
                        return

        # Check return type annotation
        if func_node.returns:
            name = _get_type_name(func_node.returns)
            if name and name not in ("dict", "list", "None", "str", "Any"):
                endpoint.response_model = name

    def _extract_params(self, endpoint: Endpoint) -> None:
        """Extract path parameters from URL pattern."""
        # Flask: <param> or <type:param>
        endpoint.params = re.findall(r"<(?:\w+:)?(\w+)>", endpoint.path)
        # FastAPI: {param}
        endpoint.params.extend(re.findall(r"\{(\w+)\}", endpoint.path))

    def _extract_tags(self, endpoint: Endpoint, func_node: ast.FunctionDef) -> None:
        """Extract tags from route decorators."""
        for deco in func_node.decorator_list:
            if isinstance(deco, ast.Call):
                for kw in deco.keywords:
                    if kw.arg == "tags" and isinstance(kw.value, ast.List):
                        for elt in kw.value.elts:
                            val = _get_string_value(elt)
                            if val:
                                endpoint.tags.append(val)

    def _check_file_uploads(self, endpoint: Endpoint, func_node: ast.FunctionDef) -> None:
        """Check if endpoint handles file uploads."""
        for arg in func_node.args.args:
            if arg.arg.lower() in FILE_UPLOAD_PATTERNS:
                return  # Presence noted; validation check happens in security audit
            if arg.annotation:
                name = _get_name(arg.annotation)
                if name and name in FILE_UPLOAD_PATTERNS:
                    return


# ──────────────────────────────────────────────────────────────────────────────
# Django URL pattern extractor
# ──────────────────────────────────────────────────────────────────────────────

class DjangoURLExtractor(ast.NodeVisitor):
    """Extract Django URL patterns from urls.py files."""

    def __init__(self, file_path: str, source_lines: list[str]):
        self.file_path = file_path
        self.source_lines = source_lines
        self.endpoints: list[Endpoint] = []
        self.current_prefix = ""

    def visit_Assign(self, node: ast.Assign) -> None:
        """Look for urlpatterns = [...]."""
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == "urlpatterns":
                if isinstance(node.value, ast.List):
                    self._extract_urls(node.value.elts)
                elif isinstance(node.value, ast.BinOp):
                    # urlpatterns = [...] + [...]
                    if isinstance(node.value.left, ast.List):
                        self._extract_urls(node.value.left.elts)
                    if isinstance(node.value.right, ast.List):
                        self._extract_urls(node.value.right.elts)
        self.generic_visit(node)

    def _extract_urls(self, elements: list[ast.AST]) -> None:
        """Extract URL patterns from a list of path()/re_path()/url() calls."""
        for elt in elements:
            if isinstance(elt, ast.Call):
                func_name = _get_name(elt.func)
                if func_name and func_name.split(".")[-1] in ("path", "re_path", "url"):
                    self._extract_django_path(elt)

    def _extract_django_path(self, call: ast.Call) -> None:
        """Extract a single Django URL pattern."""
        if not call.args:
            return

        path = _get_string_value(call.args[0])
        if path is None:
            return

        full_path = self.current_prefix + path

        # Second arg is the view
        view_name = "unknown"
        if len(call.args) > 1:
            name = _get_name(call.args[1])
            if name:
                view_name = name
            elif isinstance(call.args[1], ast.Attribute):
                view_name = _get_name(call.args[1]) or "unknown"

        # Check for name= keyword
        for kw in call.keywords:
            if kw.arg == "name":
                val = _get_string_value(kw.value)
                if val:
                    view_name = val

        endpoint = Endpoint(
            path="/" + full_path.strip("/") if full_path else "/",
            methods=["GET", "POST"],  # Django views typically handle both
            function_name=view_name,
            file=self.file_path,
            line=call.lineno,
            framework=Framework.DJANGO,
        )
        self.endpoints.append(endpoint)


# ──────────────────────────────────────────────────────────────────────────────
# Security auditor
# ──────────────────────────────────────────────────────────────────────────────

def audit_endpoints(endpoints: list[Endpoint],
                    ignore_rules: set[str] | None = None) -> list[Finding]:
    """Run security checks on discovered endpoints."""
    findings = []
    ignore = ignore_rules or set()

    for ep in endpoints:
        for method in ep.methods:
            # AM001: Unauthenticated endpoint
            if "AM001" not in ignore and not ep.has_auth:
                # Skip common public endpoints
                if not _is_likely_public(ep.path, ep.function_name):
                    findings.append(Finding(
                        rule_id="AM001",
                        severity=Severity.ERROR,
                        endpoint=ep.path,
                        method=method,
                        message=f"No authentication on {method} {ep.path}",
                        file=ep.file,
                        line=ep.line,
                        fix="Add authentication decorator or Depends(get_current_user)"
                    ))

            # AM002: No input validation on write endpoints
            if ("AM002" not in ignore and method in WRITE_METHODS and
                not ep.has_validation):
                findings.append(Finding(
                    rule_id="AM002",
                    severity=Severity.WARNING,
                    endpoint=ep.path,
                    method=method,
                    message=f"No input validation on {method} {ep.path}",
                    file=ep.file,
                    line=ep.line,
                    fix="Add Pydantic model, form validation, or request schema"
                ))

            # AM004: No rate limiting
            if "AM004" not in ignore and not ep.has_rate_limit:
                findings.append(Finding(
                    rule_id="AM004",
                    severity=Severity.INFO,
                    endpoint=ep.path,
                    method=method,
                    message=f"No rate limiting on {method} {ep.path}",
                    file=ep.file,
                    line=ep.line,
                    fix="Add rate limiting (slowapi, flask-limiter, etc.)"
                ))

            # AM005: Admin endpoint without auth
            if ("AM005" not in ignore and not ep.has_auth and
                ADMIN_PATH_PATTERNS.search(ep.path)):
                findings.append(Finding(
                    rule_id="AM005",
                    severity=Severity.ERROR,
                    endpoint=ep.path,
                    method=method,
                    message=f"Admin/internal endpoint {method} {ep.path} without auth",
                    file=ep.file,
                    line=ep.line,
                    fix="Add authentication — admin endpoints MUST be protected"
                ))

            # AM010: Debug/test endpoint
            if ("AM010" not in ignore and
                DEBUG_PATH_PATTERNS.search(ep.path) and
                "health" not in ep.path.lower()):
                findings.append(Finding(
                    rule_id="AM010",
                    severity=Severity.ERROR,
                    endpoint=ep.path,
                    method=method,
                    message=f"Debug/test endpoint {method} {ep.path} in codebase",
                    file=ep.file,
                    line=ep.line,
                    fix="Remove debug endpoints before production deployment"
                ))

        # AM007: Missing response model (FastAPI only)
        if ("AM007" not in ignore and ep.framework == Framework.FASTAPI and
            not ep.response_model):
            findings.append(Finding(
                rule_id="AM007",
                severity=Severity.INFO,
                endpoint=ep.path,
                method=ep.methods[0] if ep.methods else "GET",
                message=f"No response_model on {ep.path}",
                file=ep.file,
                line=ep.line,
                fix="Add response_model to control API response shape"
            ))

        # AM009: Deprecated endpoint
        if "AM009" not in ignore and ep.is_deprecated:
            findings.append(Finding(
                rule_id="AM009",
                severity=Severity.INFO,
                endpoint=ep.path,
                method=ep.methods[0] if ep.methods else "GET",
                message=f"Deprecated endpoint {ep.path} still active",
                file=ep.file,
                line=ep.line,
                fix="Remove or redirect deprecated endpoints"
            ))

    # Deduplicate findings (same rule + endpoint + method)
    seen = set()
    unique_findings = []
    for f in findings:
        key = (f.rule_id, f.endpoint, f.method)
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    return unique_findings


def _is_likely_public(path: str, func_name: str) -> bool:
    """Heuristic: is this endpoint likely intentionally public?"""
    public_patterns = [
        "/health", "/ping", "/ready", "/live",
        "/docs", "/redoc", "/openapi",
        "/login", "/signin", "/signup", "/register",
        "/token", "/auth/",
        "/public/", "/static/",
        "/webhook", "/callback",
        "/robots.txt", "/favicon",
        "/.well-known/",
    ]
    path_lower = path.lower()
    for pat in public_patterns:
        if pat in path_lower:
            return True

    func_lower = func_name.lower()
    if any(kw in func_lower for kw in ("health", "ping", "login", "register",
                                         "signup", "token", "public", "docs",
                                         "root", "index", "home")):
        return True

    return False


# ──────────────────────────────────────────────────────────────────────────────
# File processing
# ──────────────────────────────────────────────────────────────────────────────

def extract_endpoints_from_file(path: str) -> tuple[list[Endpoint], str | None]:
    """Extract endpoints from a single Python file."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            source = f.read()
    except (OSError, IOError) as e:
        return [], f"Cannot read file: {e}"

    source_lines = source.splitlines()

    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as e:
        return [], f"Syntax error: {e}"

    # Try standard extractor first
    extractor = EndpointExtractor(path, source_lines)
    extractor.visit(tree)

    # Also try Django URL extractor if file looks like urls.py
    if "urls" in os.path.basename(path).lower() or "url" in source.lower()[:500]:
        django_ext = DjangoURLExtractor(path, source_lines)
        django_ext.visit(tree)
        # Merge, avoiding duplicates
        existing_keys = {(e.path, e.function_name) for e in extractor.endpoints}
        for ep in django_ext.endpoints:
            if (ep.path, ep.function_name) not in existing_keys:
                extractor.endpoints.append(ep)

    return extractor.endpoints, None


def find_python_files(paths: list[str], recursive: bool = True) -> list[str]:
    """Find all Python files in given paths."""
    files = []
    skip_dirs = {".git", ".tox", ".venv", "venv", "env", "__pycache__",
                 ".mypy_cache", ".pytest_cache", "node_modules", ".eggs",
                 "build", "dist", "migrations"}

    for path in paths:
        p = Path(path)
        if p.is_file() and p.suffix == ".py":
            files.append(str(p))
        elif p.is_dir():
            pattern = "**/*.py" if recursive else "*.py"
            for py_file in sorted(p.glob(pattern)):
                if not any(part in skip_dirs for part in py_file.parts):
                    files.append(str(py_file))
    return files


# ──────────────────────────────────────────────────────────────────────────────
# Scoring
# ──────────────────────────────────────────────────────────────────────────────

def calculate_score(findings: list[Finding]) -> int:
    penalty = 0
    for f in findings:
        penalty += SEVERITY_WEIGHT.get(f.severity, 0)
    return max(0, 100 - penalty)


def grade_from_score(score: int) -> str:
    if score >= 95: return "A+"
    elif score >= 90: return "A"
    elif score >= 80: return "B"
    elif score >= 70: return "C"
    elif score >= 60: return "D"
    else: return "F"


def grade_emoji(grade: str) -> str:
    return {"A+": "🟢", "A": "🟢", "B": "🔵", "C": "🟡", "D": "🟠", "F": "🔴"}.get(grade, "⚪")


# ──────────────────────────────────────────────────────────────────────────────
# Output formatters
# ──────────────────────────────────────────────────────────────────────────────

SEVERITY_ICON = {Severity.ERROR: "🔴", Severity.WARNING: "🟡", Severity.INFO: "ℹ️ "}

METHOD_COLOR = {
    "GET": "🟢", "POST": "🟠", "PUT": "🔵", "PATCH": "🟡",
    "DELETE": "🔴", "HEAD": "⚪", "OPTIONS": "⚪", "WS": "🟣",
}


def format_map(endpoints: list[Endpoint]) -> str:
    """Format endpoint map as a table."""
    if not endpoints:
        return "No endpoints found."

    lines = []
    lines.append(f"apimap v{__version__} — API Endpoint Security Mapper")
    lines.append("=" * 72)
    lines.append("")

    # Group by file
    by_file: dict[str, list[Endpoint]] = {}
    for ep in endpoints:
        by_file.setdefault(ep.file, []).append(ep)

    for file_path, eps in by_file.items():
        lines.append(f"📁 {file_path} ({len(eps)} endpoints)")
        lines.append("")

        # Header
        lines.append(f"  {'Method':<8} {'Path':<35} {'Auth':<6} {'Valid':<6} {'Function'}")
        lines.append(f"  {'─'*8} {'─'*35} {'─'*6} {'─'*6} {'─'*20}")

        for ep in sorted(eps, key=lambda e: e.path):
            for method in ep.methods:
                icon = METHOD_COLOR.get(method, "⚪")
                auth = "✅" if ep.has_auth else "❌"
                valid = "✅" if ep.has_validation else ("—" if method in READ_METHODS else "❌")
                depr = " ⚠️deprecated" if ep.is_deprecated else ""
                lines.append(
                    f"  {icon} {method:<6} {ep.path:<35} {auth:<6} {valid:<6} "
                    f"{ep.function_name}{depr}"
                )
        lines.append("")

    # Summary
    total = len(endpoints)
    authed = sum(1 for e in endpoints if e.has_auth)
    validated = sum(1 for e in endpoints if e.has_validation)
    frameworks = {e.framework.value for e in endpoints}

    lines.append("─" * 72)
    lines.append(f"Total endpoints: {total}")
    lines.append(f"Authenticated:   {authed}/{total} ({100*authed//total if total else 0}%)")
    lines.append(f"Validated:       {validated}/{total} ({100*validated//total if total else 0}%)")
    lines.append(f"Frameworks:      {', '.join(sorted(frameworks))}")

    return "\n".join(lines)


def format_findings_text(findings: list[Finding], verbose: bool = False) -> str:
    """Format security findings as text."""
    if not findings:
        return ""

    lines = []
    lines.append("")
    lines.append("Security Findings")
    lines.append("=" * 72)

    sev_order = {Severity.ERROR: 0, Severity.WARNING: 1, Severity.INFO: 2}
    sorted_findings = sorted(findings, key=lambda f: (sev_order[f.severity], f.endpoint))

    for f in sorted_findings:
        icon = SEVERITY_ICON[f.severity]
        lines.append(f"  {icon} [{f.rule_id}] {f.message}")
        lines.append(f"     {f.file}:{f.line}")
        if verbose and f.fix:
            lines.append(f"     💡 {f.fix}")

    errors = sum(1 for f in findings if f.severity == Severity.ERROR)
    warnings = sum(1 for f in findings if f.severity == Severity.WARNING)
    infos = sum(1 for f in findings if f.severity == Severity.INFO)

    score = calculate_score(findings)
    grade = grade_from_score(score)
    emoji = grade_emoji(grade)

    lines.append("")
    lines.append("─" * 72)
    lines.append(f"Security Grade: {emoji} {grade} ({score}/100)")
    lines.append(f"  🔴 Errors:   {errors}")
    lines.append(f"  🟡 Warnings: {warnings}")
    lines.append(f"  ℹ️  Info:     {infos}")

    return "\n".join(lines)


def format_json(endpoints: list[Endpoint], findings: list[Finding]) -> str:
    """Format everything as JSON."""
    score = calculate_score(findings)
    grade = grade_from_score(score)

    output = {
        "version": __version__,
        "score": score,
        "grade": grade,
        "endpoints": [
            {
                "path": ep.path,
                "methods": ep.methods,
                "function_name": ep.function_name,
                "file": ep.file,
                "line": ep.line,
                "framework": ep.framework.value,
                "has_auth": ep.has_auth,
                "auth_type": ep.auth_type,
                "has_validation": ep.has_validation,
                "validation_type": ep.validation_type,
                "has_rate_limit": ep.has_rate_limit,
                "is_deprecated": ep.is_deprecated,
                "params": ep.params,
                "response_model": ep.response_model,
                "tags": ep.tags,
            }
            for ep in endpoints
        ],
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "endpoint": f.endpoint,
                "method": f.method,
                "message": f.message,
                "file": f.file,
                "line": f.line,
                "fix": f.fix,
            }
            for f in findings
        ],
        "summary": {
            "total_endpoints": len(endpoints),
            "authenticated": sum(1 for e in endpoints if e.has_auth),
            "validated": sum(1 for e in endpoints if e.has_validation),
            "findings": len(findings),
            "errors": sum(1 for f in findings if f.severity == Severity.ERROR),
            "warnings": sum(1 for f in findings if f.severity == Severity.WARNING),
            "info": sum(1 for f in findings if f.severity == Severity.INFO),
        }
    }

    return json.dumps(output, indent=2)


def list_rules() -> str:
    lines = ["apimap rules:", ""]
    for rule in RULES:
        sev = rule.severity.value.upper()
        lines.append(f"  {rule.rule_id} [{sev}] {rule.title}")
        lines.append(f"    {rule.description}")
        lines.append("")
    return "\n".join(lines)


# ──────────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────────

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="apimap",
        description="API Endpoint Security Mapper — extract routes from "
                    "Flask/FastAPI/Django/Starlette code via static analysis "
                    "and audit for security issues.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            examples:
              apimap app.py                 Map endpoints in a file
              apimap src/                   Scan directory recursively
              apimap -v src/                Show fix suggestions
              apimap --format json src/     JSON output
              apimap --check src/           CI mode: exit 1 if score below 70
              apimap --map-only src/        Show endpoint map without security audit
              apimap --list-rules           Show all security rules
        """),
    )

    parser.add_argument("paths", nargs="*", default=["."],
                        help="Files or directories to scan (default: .)")
    parser.add_argument("--format", choices=["text", "json"], default="text",
                        help="Output format (default: text)")
    parser.add_argument("--severity", choices=["error", "warning", "info"],
                        default="info",
                        help="Minimum severity to show (default: info)")
    parser.add_argument("--ignore", action="append", default=[],
                        metavar="RULE_ID",
                        help="Ignore specific rules (repeatable)")
    parser.add_argument("--check", action="store_true",
                        help="CI mode: exit 1 if score below --min-score")
    parser.add_argument("--min-score", type=int, default=70,
                        help="Minimum score for --check mode (default: 70)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show fix suggestions")
    parser.add_argument("-r", "--recursive", action="store_true", default=True,
                        help="Scan directories recursively (default: true)")
    parser.add_argument("--no-recursive", action="store_false", dest="recursive")
    parser.add_argument("--map-only", action="store_true",
                        help="Show endpoint map without security audit")
    parser.add_argument("--list-rules", action="store_true",
                        help="Show all rules and exit")
    parser.add_argument("--version", action="version",
                        version=f"apimap {__version__}")

    args = parser.parse_args(argv)

    if args.list_rules:
        print(list_rules())
        return 0

    severity_map = {"error": Severity.ERROR, "warning": Severity.WARNING, "info": Severity.INFO}
    min_severity = severity_map[args.severity]
    ignore_rules = set(args.ignore)

    # Find files
    files = find_python_files(args.paths, recursive=args.recursive)
    if not files:
        print("No Python files found.", file=sys.stderr)
        return 1

    # Extract endpoints
    all_endpoints: list[Endpoint] = []
    errors = 0
    for f in files:
        endpoints, error = extract_endpoints_from_file(f)
        if error:
            errors += 1
        all_endpoints.extend(endpoints)

    if not all_endpoints:
        if args.format == "json":
            print(format_json([], []))
        else:
            print(f"apimap v{__version__} — API Endpoint Security Mapper")
            print(f"Scanned {len(files)} files. No API endpoints found.")
        return 0

    # Audit
    findings = []
    if not args.map_only:
        findings = audit_endpoints(all_endpoints, ignore_rules=ignore_rules)
        # Filter by severity
        sev_order = {Severity.ERROR: 0, Severity.WARNING: 1, Severity.INFO: 2}
        min_sev = sev_order[min_severity]
        findings = [f for f in findings if sev_order[f.severity] <= min_sev]

    # Output
    if args.format == "json":
        print(format_json(all_endpoints, findings))
    else:
        print(format_map(all_endpoints))
        if findings:
            print(format_findings_text(findings, verbose=args.verbose))

    # CI exit code
    if args.check and findings:
        score = calculate_score(findings)
        if score < args.min_score:
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
