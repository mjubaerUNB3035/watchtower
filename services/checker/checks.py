# services/checker/checks.py
import ipaddress
from urllib.parse import urlparse

# brands people copy
BRANDS = [
    "paypal", "google", "microsoft", "amazon", "apple",
    "facebook", "instagram", "netflix", "visa",
]

# words fake pages use
BAIT_WORDS = [
    "verify", "secure", "login", "account", "update",
    "confirm", "suspended", "unlock", "free", "prize",
]

# digit lookalikes
DIGIT_SWAPS = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
}


# clean the link
def clean_url(raw):
    text = raw.strip()
    if "://" not in text:
        text = "https://" + text
    return text


# is the host an ip address
def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# swap digits back to letters
def unswap(name):
    letters = []
    for char in name:
        letters.append(DIGIT_SWAPS.get(char, char))
    return "".join(letters)


# lookalike brand check
def lookalike(host):
    plain = unswap(host.lower())
    for brand in BRANDS:
        if brand in plain:
            real = plain == brand + ".com"
            real_sub = plain.endswith("." + brand + ".com")
            if not real and not real_sub:
                return brand
    return None


# run all checks
def check_url(raw):
    url = clean_url(raw)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    findings = []

    # no host
    if not host:
        findings.append({
            "check": "bad link",
            "detail": "This does not look like a website address.",
            "points": 50,
        })
        return url, host, findings

    # not https
    if parsed.scheme != "https":
        findings.append({
            "check": "not secure",
            "detail": "The link does not use https.",
            "points": 20,
        })

    # ip address host
    if is_ip(host):
        findings.append({
            "check": "ip address",
            "detail": "Real companies use a name, not a raw ip address.",
            "points": 40,
        })

    # lookalike brand
    brand = lookalike(host)
    if brand:
        findings.append({
            "check": "lookalike name",
            "detail": "The name copies " + brand + " but is not " + brand + ".com.",
            "points": 50,
        })

    # bait words, more words more points
    found = []
    for word in BAIT_WORDS:
        if word in host or word in parsed.path.lower():
            found.append(word)
    if found:
        findings.append({
            "check": "bait words",
            "detail": "The link pushes you with words like " + ", ".join(found) + ".",
            "points": 10 + 10 * len(found),
        })

    # many dashes or dots
    if host.count("-") >= 3 or host.count(".") >= 4:
        findings.append({
            "check": "messy name",
            "detail": "The name has many dashes or parts, a fake page habit.",
            "points": 15,
        })

    # punycode
    if "xn--" in host:
        findings.append({
            "check": "hidden letters",
            "detail": "The name hides lookalike letters (punycode).",
            "points": 40,
        })

    # long link
    if len(url) > 120:
        findings.append({
            "check": "very long link",
            "detail": "The link is unusually long.",
            "points": 10,
        })

    return url, host, findings


# verdict from points
def verdict_of(findings):
    points = 0
    for finding in findings:
        points = points + finding["points"]
    if points >= 50:
        return "dangerous", points
    if points >= 20:
        return "suspicious", points
    return "safe", points