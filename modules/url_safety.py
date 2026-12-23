
import http.client
import ipaddress
import socket
import ssl

from urllib.parse import urlparse, urljoin


MAX_REDIRECTS = 5
MAX_RESPONSE_SIZE = 2 * 1024 * 1024
TIMEOUT = 10


class UnsafeURL(ValueError):
    pass


class PinnedHTTPConnection(http.client.HTTPConnection):

    def __init__(self, host, port, pinned_ip):
        super().__init__(host, port, timeout=TIMEOUT)
        self.pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection(
            (self.pinned_ip, self.port),
            timeout=TIMEOUT
        )


class PinnedHTTPSConnection(http.client.HTTPSConnection):

    def __init__(self, host, port, pinned_ip):
        super().__init__(host, port, timeout=TIMEOUT)
        self.pinned_ip = pinned_ip
        self.context = ssl.create_default_context()

    def connect(self):
        raw_socket = socket.create_connection(
            (self.pinned_ip, self.port),
            timeout=TIMEOUT
        )

        try:
            self.sock = self.context.wrap_socket(
                raw_socket,
                server_hostname=self.host
            )
        except Exception:
            raw_socket.close()
            raise


def resolve_public_ip(hostname, port):

    try:
        results = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM
        )

    except socket.gaierror:
        raise UnsafeURL(
            "Website hostname could not be resolved"
        )

    addresses = list(dict.fromkeys(
        result[4][0] for result in results
    ))

    if not addresses:
        raise UnsafeURL(
            "Website hostname has no valid address"
        )

    for address in addresses:

        try:
            ip = ipaddress.ip_address(
                address.split("%")[0]
            )

        except ValueError:
            raise UnsafeURL("Invalid IP address")

        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped

        if not ip.is_global:
            raise UnsafeURL(
                "Private, local and reserved IP addresses are blocked"
            )

    return addresses[0]


def validate_and_resolve(url):

    if not isinstance(url, str) or not url.strip():
        raise UnsafeURL(
            "A valid website URL is required"
        )

    url = url.strip()

    if len(url) > 2048:
        raise UnsafeURL("Website URL is too long")

    try:
        parsed = urlparse(url)
        port = parsed.port

    except ValueError:
        raise UnsafeURL(
            "Invalid website URL or port"
        )

    if parsed.scheme not in ("http", "https"):
        raise UnsafeURL(
            "Only HTTP and HTTPS URLs are allowed"
        )

    if not parsed.hostname:
        raise UnsafeURL(
            "Invalid website hostname"
        )

    if parsed.username or parsed.password:
        raise UnsafeURL(
            "Credentials in URLs are not allowed"
        )

    hostname = parsed.hostname.rstrip(".").lower()

    if (
        not hostname
        or hostname == "localhost"
        or hostname.endswith(".localhost")
        or hostname.endswith(".local")
        or "%" in hostname
    ):
        raise UnsafeURL(
            "Local network addresses are not allowed"
        )

    port = port or (
        443 if parsed.scheme == "https" else 80
    )

    if not 1 <= port <= 65535:
        raise UnsafeURL("Invalid website port")

    pinned_ip = resolve_public_ip(
        hostname,
        port
    )

    return (
        url,
        parsed,
        hostname,
        port,
        pinned_ip
    )


def validate_public_url(url):

    validated_url, _, _, _, _ = validate_and_resolve(url)

    return validated_url


def safe_fetch(url):

    current_url = url

    for redirect_count in range(MAX_REDIRECTS + 1):

        (
            current_url,
            parsed,
            hostname,
            port,
            pinned_ip
        ) = validate_and_resolve(current_url)

        if parsed.scheme == "https":

            connection = PinnedHTTPSConnection(
                hostname,
                port,
                pinned_ip
            )

        else:

            connection = PinnedHTTPConnection(
                hostname,
                port,
                pinned_ip
            )

        host_header = (
            f"[{hostname}]"
            if ":" in hostname
            else hostname
        )

        if parsed.port is not None:
            host_header = f"{host_header}:{port}"

        path = parsed.path or "/"

        if parsed.query:
            path += "?" + parsed.query

        try:

            connection.request(
                "GET",
                path,
                headers={
                    "Host": host_header,
                    "User-Agent": "CyberShield-X/1.0",
                    "Connection": "close"
                }
            )

            response = connection.getresponse()

            if response.status in (301, 302, 303, 307, 308):

                location = response.getheader("Location")

                # Close redirect response without reading
                # an unlimited response body.
                response.close()
                connection.close()

                if not location:
                    raise UnsafeURL(
                        "Invalid redirect response"
                    )

                if redirect_count >= MAX_REDIRECTS:
                    raise UnsafeURL(
                        "Too many redirects"
                    )

                current_url = urljoin(
                    current_url,
                    location
                )

                continue

            content = response.read(
                MAX_RESPONSE_SIZE + 1
            )

            if len(content) > MAX_RESPONSE_SIZE:
                raise UnsafeURL(
                    "Website response exceeds 2 MB limit"
                )

            result = {
                "status_code": response.status,
                "headers": dict(response.getheaders()),
                "content": content,
                "final_url": current_url
            }

            response.close()
            connection.close()

            return result

        except UnsafeURL:

            connection.close()
            raise

        except Exception:

            connection.close()

            raise UnsafeURL(
                "Website connection failed"
            )

    raise UnsafeURL("Too many redirects")
