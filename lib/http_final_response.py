"""HTTP client support for final responses following informational headers."""

import http.client


class FinalHTTPResponse(http.client.HTTPResponse):
    def _read_status(self):
        # HTTPResponse normally consumes only 100 Continue before the final status.
        for _ in range(17):
            version, status, reason = super()._read_status()
            if not 100 <= status < 200 or status == 101:
                return version, status, reason
            headers = http.client.parse_headers(self.fp)
            if "Content-Length" in headers or "Transfer-Encoding" in headers:
                raise http.client.HTTPException("invalid informational response framing")
        raise http.client.HTTPException("too many informational responses")
