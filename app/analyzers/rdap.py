import httpx

RDAP_TIMEOUT = httpx.Timeout(
    connect=3.0,
    read=5.0,
    write=5.0,
    pool=3.0,
)


RDAP_BOOTSTRAP_URL = "https://rdap.org/domain/"


def get_rdap_data(domain: str) -> dict:
    """
    Retrieve public domain registration information
    through RDAP.
    """

    result = {
        "domain": domain,
        "found": False,
        "registrar": None,
        "created": None,
        "expires": None,
        "status": [],
        "nameservers": [],
        "error": None,
    }

    url = RDAP_BOOTSTRAP_URL + domain

    try:
        response = httpx.get(
            url,
            timeout=RDAP_TIMEOUT,
            follow_redirects=False,
        )

        if 300 <= response.status_code < 400:
            result["error"] = (
                "RDAP server returned a redirect. "
                "Redirects are not followed for security reasons."
            )
            return result

        if response.status_code == 404:
            result["error"] = "No RDAP registration record found."
            return result

        response.raise_for_status()

        data = response.json()

        result["found"] = True

        # --------------------------------
        # Events
        # --------------------------------

        for event in data.get("events", []):
            event_action = event.get("eventAction")
            event_date = event.get("eventDate")

            if event_action == "registration":
                result["created"] = event_date

            elif event_action == "expiration":
                result["expires"] = event_date

        # --------------------------------
        # Status
        # --------------------------------

        result["status"] = data.get("status", [])

        # --------------------------------
        # Nameservers
        # --------------------------------

        for nameserver in data.get("nameservers", []):
            name = nameserver.get("ldhName")

            if name:
                result["nameservers"].append(name)

        # --------------------------------
        # Registrar
        # --------------------------------

        for entity in data.get("entities", []):
            roles = entity.get("roles", [])

            if "registrar" not in roles:
                continue

            vcard = entity.get("vcardArray", [])

            if len(vcard) < 2:
                continue

            for field in vcard[1]:
                if len(field) >= 4 and field[0] == "fn":
                    result["registrar"] = field[3]
                    break

            if result["registrar"]:
                break

    except httpx.TimeoutException:
        result["error"] = "RDAP request timed out."

    except httpx.HTTPStatusError as error:
        result["error"] = (
            f"RDAP server returned HTTP {error.response.status_code}."
        )

    except Exception as error:
        result["error"] = f"RDAP lookup failed: {error}"

    return result
