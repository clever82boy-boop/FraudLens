import dns.resolver


def get_dns_records(domain: str) -> dict:
    """
    Collect basic DNS intelligence for a domain.
    """

    result = {
        "domain": domain,
        "a": [],
        "aaaa": [],
        "mx": [],
        "ns": [],
        "txt": [],
        "errors": [],
    }

    record_types = {
        "a": "A",
        "aaaa": "AAAA",
        "mx": "MX",
        "ns": "NS",
        "txt": "TXT",
    }

    for key, record_type in record_types.items():
        try:
            answers = dns.resolver.resolve(
                domain,
                record_type,
                lifetime=5,
            )

            for answer in answers:
                result[key].append(str(answer))

        except dns.resolver.NoAnswer:
            pass

        except dns.resolver.NXDOMAIN:
            result["errors"].append(
                f"Domain does not exist: {domain}"
            )
            break

        except dns.resolver.Timeout:
            result["errors"].append(
                f"DNS lookup timed out for {record_type}"
            )

        except Exception as error:
            result["errors"].append(
                f"{record_type} lookup failed: {error}"
            )

    return result
