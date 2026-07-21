import ipaddress

def validate_target_subnet(target: str) -> tuple[bool, str]:
    """
    Validates whether the user-provided target is a valid IPv4/IPv6 address or CIDR subnet network.
    Returns (is_valid, sanitized_string_or_error_msg).
    """
    if not target or not isinstance(target, str):
        return False, "Target input cannot be empty."

    target = target.strip()

    # Try parsing as Single IP (e.g. 192.168.1.50)
    try:
        ip = ipaddress.ip_address(target)
        return True, str(ip)
    except ValueError:
        pass

    # Try parsing as IP Network (e.g. 192.168.1.0/24)
    try:
        net = ipaddress.ip_network(target, strict=False)
        # Prevent dangerous ultra-wide subnets like 0.0.0.0/0
        if net.prefixlen < 16:
            return False, "Subnet mask too wide (minimum prefix is /16 for local network auditing)."
        return True, str(net)
    except ValueError:
        return False, f"Invalid IP address or CIDR subnet format: '{target}'."

