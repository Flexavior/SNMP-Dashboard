"""Best-effort application inference for connections.

The router does not expose DPI/SNI over SNMP, so apps are inferred from:
  1. the destination domain (reverse-DNS name), which is reliable for
     many large services, and
  2. the destination port / protocol.
Labels are shown as inferred, not authoritative.
"""

DOMAIN_RULES = [
    ("googlevideo", "YouTube", "streaming"),
    ("youtube", "YouTube", "streaming"),
    ("ytimg", "YouTube", "streaming"),
    ("yt3.ggpht", "YouTube", "streaming"),
    ("nflxvideo", "Netflix", "streaming"),
    ("nflxso", "Netflix", "streaming"),
    ("nflximg", "Netflix", "streaming"),
    ("netflix", "Netflix", "streaming"),
    ("ttvnw", "Twitch", "streaming"),
    ("twitch", "Twitch", "streaming"),
    ("spotify", "Spotify", "streaming"),
    ("scdn.co", "Spotify", "streaming"),
    ("soundcloud", "SoundCloud", "streaming"),
    ("tiktokcdn", "TikTok", "social"),
    ("tiktokv", "TikTok", "social"),
    ("tiktok", "TikTok", "social"),
    ("musical.ly", "TikTok", "social"),
    ("fbcdn", "Facebook", "social"),
    ("facebook", "Facebook", "social"),
    ("cdninstagram", "Instagram", "social"),
    ("instagram", "Instagram", "social"),
    ("whatsapp", "WhatsApp", "social"),
    ("telegram", "Telegram", "social"),
    ("tdesktop", "Telegram", "social"),
    ("discord", "Discord", "social"),
    ("twimg", "X/Twitter", "social"),
    ("twitter", "X/Twitter", "social"),
    ("x.com", "X/Twitter", "social"),
    ("snapchat", "Snapchat", "social"),
    ("line-apps", "LINE", "social"),
    ("line.me", "LINE", "social"),
    ("zoom.us", "Zoom", "voip"),
    ("zoomgov", "Zoom", "voip"),
    ("meet.google", "Google Meet", "voip"),
    ("teams.microsoft", "Microsoft Teams", "voip"),
    ("teams.live", "Microsoft Teams", "voip"),
    ("skype", "Skype", "voip"),
    ("steamstatic", "Steam", "gaming"),
    ("steampowered", "Steam", "gaming"),
    ("steamcontent", "Steam", "gaming"),
    ("epicgames", "Epic Games", "gaming"),
    ("riotgames", "Riot Games", "gaming"),
    ("blizzard", "Blizzard", "gaming"),
    ("playstation", "PlayStation", "gaming"),
    ("xboxlive", "Xbox Live", "gaming"),
    ("nintendo", "Nintendo", "gaming"),
    ("roblox", "Roblox", "gaming"),
    ("mojang", "Minecraft", "gaming"),
    ("microsoft", "Microsoft", "cloud"),
    ("windowsupdate", "Windows Update", "system"),
    ("msftconnecttest", "Windows", "system"),
    ("msftncsi", "Windows", "system"),
    ("office", "Microsoft 365", "cloud"),
    ("sharepoint", "Microsoft 365", "cloud"),
    ("onedrive", "OneDrive", "cloud"),
    ("azure", "Azure", "cloud"),
    ("amazonaws", "AWS", "cloud"),
    ("cloudfront", "CloudFront", "cloud"),
    ("akamai", "Akamai CDN", "cloud"),
    ("akamaiedge", "Akamai CDN", "cloud"),
    ("cloudflare", "Cloudflare", "cloud"),
    ("fastly", "Fastly CDN", "cloud"),
    ("icloud", "iCloud", "cloud"),
    ("apple-relay", "iCloud Relay", "cloud"),
    ("aaplimg", "Apple", "cloud"),
    ("mzstatic", "Apple", "cloud"),
    ("apple.com", "Apple", "cloud"),
    ("dropbox", "Dropbox", "cloud"),
    ("drive.google", "Google Drive", "cloud"),
    ("gstatic", "Google", "web"),
    ("googleapis", "Google", "web"),
    ("ggpht", "Google", "web"),
    ("google", "Google", "web"),
    ("github", "GitHub", "web"),
    ("openai", "ChatGPT", "web"),
    ("chatgpt", "ChatGPT", "web"),
    ("anthropic", "Claude", "web"),
    ("claude.ai", "Claude", "web"),
    ("paypal", "PayPal", "web"),
    ("shopee", "Shopee", "web"),
    ("lazada", "Lazada", "web"),
    ("grab.com", "Grab", "web"),
    ("dns.google", "DNS", "system"),
    ("one.one.one.one", "DNS", "system"),
    ("torrent", "BitTorrent", "p2p"),
    ("tracker", "BitTorrent", "p2p"),
]

PORT_RULES = {
    20: ("FTP data", "system"),
    21: ("FTP", "system"),
    22: ("SSH", "system"),
    23: ("Telnet", "system"),
    25: ("SMTP", "system"),
    53: ("DNS", "system"),
    67: ("DHCP", "system"),
    68: ("DHCP", "system"),
    80: ("HTTP", "web"),
    110: ("POP3", "system"),
    123: ("NTP", "system"),
    139: ("SMB", "system"),
    143: ("IMAP", "system"),
    443: ("HTTPS", "web"),
    445: ("SMB", "system"),
    465: ("SMTPS", "system"),
    500: ("IPsec", "system"),
    587: ("SMTP", "system"),
    631: ("Printing", "system"),
    853: ("DNS over TLS", "system"),
    993: ("IMAPS", "system"),
    995: ("POP3S", "system"),
    1194: ("OpenVPN", "system"),
    1900: ("SSDP", "system"),
    1935: ("RTMP", "streaming"),
    3074: ("Xbox Live", "gaming"),
    3389: ("Remote Desktop", "system"),
    3478: ("STUN", "voip"),
    3479: ("STUN", "voip"),
    4500: ("IPsec", "system"),
    5060: ("SIP", "voip"),
    5061: ("SIP/TLS", "voip"),
    5222: ("XMPP", "social"),
    5223: ("APNs", "system"),
    5228: ("Google Play", "system"),
    5229: ("Google Play", "system"),
    5230: ("Google Play", "system"),
    5349: ("STUN/TLS", "voip"),
    5353: ("mDNS", "system"),
    6881: ("BitTorrent", "p2p"),
    6882: ("BitTorrent", "p2p"),
    6883: ("BitTorrent", "p2p"),
    6889: ("BitTorrent", "p2p"),
    8080: ("HTTP proxy", "web"),
    8443: ("HTTPS alt", "web"),
    8888: ("HTTP alt", "web"),
    9100: ("Printing", "system"),
    19302: ("Google Meet", "voip"),
    19305: ("Google Meet", "voip"),
    25565: ("Minecraft", "gaming"),
    27015: ("Steam", "gaming"),
    27036: ("Steam", "gaming"),
    51413: ("Transmission", "p2p"),
    51820: ("WireGuard", "system"),
}


def app_from_domain(domain):
    if not domain:
        return None
    lowered = domain.lower()
    for needle, app, category in DOMAIN_RULES:
        if needle in lowered:
            return app, category
    return None


def classify(proto, dport, domain=None):
    """Return (app_label, category)."""
    domain_app = app_from_domain(domain)
    if domain_app:
        return domain_app

    try:
        port = int(dport)
    except (TypeError, ValueError):
        port = 0

    if 6881 <= port <= 6999:
        return "BitTorrent", "p2p"
    if 27015 <= port <= 27050:
        return "Steam", "gaming"

    rule = PORT_RULES.get(port)
    if rule:
        return rule

    proto = (proto or "").lower()
    if proto == "udp":
        if port >= 1024:
            return "UDP high port", "other"
        return "UDP", "other"
    if proto in ("icmp", "icmpv6"):
        return "Ping/ICMP", "system"
    if port >= 1024:
        return "TCP high port", "other"
    return "Unknown", "unknown"
