"""Count directive settings in the validated configuration dump from nginx -T."""

import re
import sys

TOKEN = re.compile(
    rb"""(?P<ignored>\s+|\#[^\r\n]*)|(?P<boundary>[;{}])|"""
    rb"""(?P<word>"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|"""
    rb"""(?:\\[\s\S]|\$\{[^{}\s]+\}|[^\s;{}'"\\#])"""
    rb"""(?:\\[\s\S]|\$\{[^{}\s]+\}|[^\s;{}'"\\])*)"""
)


REVIEW_DIRECTIVES = {b"proxy_pass", b"alias"}
CGI_GATEWAYS = {b"fastcgi_pass", b"scgi_pass", b"uwsgi_pass", b"cgi_pass"}
BACKEND_DIRECTIVES = CGI_GATEWAYS | {b"proxy_pass", b"grpc_pass"}


def statements(config):
    if not config.startswith(b"# configuration file "):
        raise ValueError("missing configuration dump")
    directive = []
    position = 0
    while position < len(config):
        token = TOKEN.match(config, position)
        if token is None:
            raise ValueError("unrecognized configuration token")
        position = token.end()
        if token.lastgroup == "word":
            value = token.group()
            if value.startswith((b'"', b"'")):
                value = value[1:-1]
            directive.append(value)
        elif token.lastgroup == "boundary":
            if directive or token.group() == b"}":
                yield token.group(), directive
            directive = []
    if directive:
        raise ValueError("unterminated directive")


def inspect_http_tls(config):
    http = ambiguous = False
    enabled = 0
    for boundary, directive in statements(config):
        if not directive:
            continue
        name, *args = directive
        if boundary == b"{":
            http |= name == b"http"
            ambiguous |= name in {b"mail", b"stream"}
        elif boundary == b";":
            if name == b"listen" and {b"ssl", b"quic"}.intersection(args[1:]):
                enabled += 1
            elif name == b"ssl" and len(args) == 1 and args[0].lower() == b"on":
                enabled += 1
            elif name == b"ssl_reject_handshake" and len(args) == 1 and args[0].lower() == b"on":
                ambiguous = True
    return enabled, int(not http or (enabled > 0 and ambiguous))


def inspect_symlinks(config):
    blocks = []
    http = global_on = False
    allowed = blocked = partial = 0
    for boundary, directive in statements(config):
        if boundary == b"}":
            if not blocks:
                raise ValueError("unexpected closing block")
            blocks.pop()
        elif boundary == b"{":
            blocks.append(directive[0])
            http |= blocks == [b"http"]
        elif directive[0] == b"disable_symlinks":
            args = directive[1:]
            if args == [b"off"] or args[:1] == [b"if_not_owner"]:
                allowed += 1
            elif args == [b"on"]:
                blocked += 1
                global_on |= blocks == [b"http"]
            else:
                partial += 1
    if blocks:
        raise ValueError("unterminated block")
    if not http or (partial and not allowed):
        result = "MANUAL"
    elif (allowed and (global_on or not blocked)) or not (allowed or blocked or partial):
        result = "VULNERABLE"
    elif global_on and not (allowed or partial):
        result = "GOOD"
    else:
        result = "MANUAL"
    return result, allowed, blocked, partial


def inspect_basic_auth(config):
    enabled = disabled = credential_files = 0
    for boundary, directive in statements(config):
        if boundary != b";" or not directive:
            continue
        if directive[0] == b"auth_basic":
            if directive[1:] == [b"off"]:
                disabled += 1
            else:
                enabled += 1
        elif directive[0] == b"auth_basic_user_file":
            credential_files += 1
    return enabled, disabled, credential_files


def inspect_upload_limits(config):
    limited = unlimited = 0
    for boundary, directive in statements(config):
        if boundary != b";" or not directive or directive[0] != b"client_max_body_size":
            continue
        if len(directive) != 2 or not re.fullmatch(rb"[0-9]+[kKmMgG]?", directive[1]):
            raise ValueError("unrecognized request body size")
        if re.fullmatch(rb"0+[kKmMgG]?", directive[1]):
            unlimited += 1
        else:
            limited += 1
    return limited, unlimited


def document_paths(config, include_aliases):
    names = {b"root", b"alias"} if include_aliases else {b"root"}
    paths = set()
    for boundary, directive in statements(config):
        if not directive or directive[0] not in names:
            continue
        if boundary != b";" or len(directive) != 2 or re.search(rb"[\x00-\x1f\x7f]", directive[1]):
            raise ValueError("unrecognized document path")
        paths.add((directive[0], directive[1]))
    return b"".join(
        (kind + b"\t" if include_aliases else b"") + path + b"\n"
        for kind, path in sorted(paths)
    )


def inspect_dump(config, name):
    active_values = {
        b"autoindex": {b"on"},
        b"ssi": {b"on"},
        b"dav_methods": {b"put", b"delete", b"mkcol", b"copy", b"move"},
    }.get(name)
    review = name in REVIEW_DIRECTIVES or name == b"cgi_gateway"
    names = CGI_GATEWAYS if name == b"cgi_gateway" else {name}
    if active_values is None and not review:
        raise ValueError("unsupported directive")
    enabled = disabled = backends = 0
    check_backends = name in {b"autoindex", b"dav_methods", b"ssi"}
    for boundary, directive in statements(config):
        if check_backends and boundary == b";" and directive and directive[0] in BACKEND_DIRECTIVES:
            backends += 1
        if not directive or directive[0] not in names:
            continue
        values = [value.lower() for value in directive[1:]]
        if boundary != b";" or not values:
            raise ValueError("invalid directive")
        if review and len(values) == 1:
            enabled += 1
        elif active_values is None:
            raise ValueError("invalid directive value")
        elif values == [b"off"]:
            disabled += 1
        elif set(values) <= active_values and (name == b"dav_methods" or len(values) == 1):
            enabled += 1
        else:
            raise ValueError("invalid directive value")
    if check_backends:
        return enabled, disabled, backends
    return enabled, disabled


if __name__ == "__main__":
    try:
        config = sys.stdin.buffer.read()
        directive = sys.argv[1].encode("ascii")
        if directive in {b"document_roots", b"document_paths"}:
            sys.stdout.buffer.write(document_paths(config, directive == b"document_paths"))
            sys.exit(0)
        if directive == b"http_tls":
            counts = inspect_http_tls(config)
        elif directive == b"disable_symlinks":
            counts = inspect_symlinks(config)
        elif directive == b"auth_basic":
            counts = inspect_basic_auth(config)
        elif directive == b"client_max_body_size":
            counts = inspect_upload_limits(config)
        else:
            counts = inspect_dump(config, directive)
        print(*counts)
    except ValueError:
        sys.exit(1)
