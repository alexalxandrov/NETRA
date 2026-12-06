"""Rule-based Russian explanations for packet metadata; no model or network calls."""
from __future__ import annotations

from .packet import classify_packet


PROTOCOL_RU = {
    "eth": "Ethernet — канальный кадр",
    "ethertype": "тип сетевого протокола",
    "vlan": "VLAN — тег виртуальной локальной сети",
    "ip": "IPv4 — адресация и маршрутизация",
    "ipv6": "IPv6 — адресация и маршрутизация",
    "tcp": "TCP — надёжное соединение с контролем доставки",
    "udp": "UDP — дейтаграммная передача без установления соединения",
    "arp": "ARP — сопоставление IPv4-адреса с MAC-адресом",
    "rarp": "RARP — обратное разрешение адреса",
    "dns": "DNS — запрос/ответ системы доменных имён",
    "mdns": "mDNS — локальное обнаружение имён без обычного DNS-сервера",
    "llmnr": "LLMNR — локальное разрешение имён",
    "nbns": "NetBIOS Name Service — локальное разрешение имён NetBIOS",
    "dhcp": "DHCP — выдача сетевой конфигурации",
    "bootp": "BOOTP/DHCP — первоначальная сетевая конфигурация",
    "dhcpv6": "DHCPv6 — выдача IPv6-конфигурации",
    "tls": "TLS — защищённый транспортный протокол",
    "ssl": "SSL — устаревшее семейство защищённых протоколов",
    "dtls": "DTLS — защищённый транспорт поверх UDP",
    "http": "HTTP — протокол веб-запросов и ответов",
    "http2": "HTTP/2 — мультиплексированный веб-протокол",
    "http3": "HTTP/3 — веб-протокол поверх QUIC",
    "quic": "QUIC — защищённый транспорт на базе UDP",
    "ssh": "SSH — защищённое удалённое управление",
    "icmp": "ICMP — управляющие сообщения IPv4",
    "icmpv6": "ICMPv6 — управляющие сообщения IPv6",
    "igmp": "IGMP — управление членством в multicast-группах",
    "eapol": "EAPOL — аутентификация доступа к сети Ethernet/Wi-Fi",
    "wlan": "IEEE 802.11 — кадр беспроводной сети Wi-Fi",
    "radiotap": "Radiotap — радиометаданные Wi-Fi-кадра",
    "smb": "SMB — общий доступ к файлам и службам Windows",
    "smb2": "SMB2/3 — современный протокол общего доступа",
    "dcerpc": "DCE/RPC — удалённый вызов процедур",
    "ntp": "NTP — синхронизация времени",
    "ssdp": "SSDP — обнаружение UPnP-устройств",
    "lldp": "LLDP — объявление соседних сетевых устройств",
    "stp": "STP — предотвращение петель на коммутаторах",
    "rtp": "RTP — передача аудио/видео в реальном времени",
    "sip": "SIP — сигнализация VoIP-сеансов",
    "snmp": "SNMP — управление сетевым оборудованием",
    "ftp": "FTP — передача файлов",
    "ftp-data": "FTP-DATA — канал передачи файлов",
    "smtp": "SMTP — отправка электронной почты",
    "imap": "IMAP — доступ к электронной почте",
    "pop": "POP — получение электронной почты",
    "pop3": "POP3 — получение электронной почты",
    "data": "полезная нагрузка, которую текущий dissector не разобрал",
    "quic": "QUIC — защищённый транспорт поверх UDP",
    "eapol": "EAPOL — обмен аутентификацией доступа к сети",
    "wlan": "IEEE 802.11 — кадр беспроводной сети Wi-Fi",
    "radiotap": "Radiotap — радиометаданные кадра Wi-Fi",
    "dhcpv6": "DHCPv6 — выдача IPv6-конфигурации",
    "ntp": "NTP — синхронизация системного времени",
    "ssdp": "SSDP — обнаружение UPnP-устройств",
}

FIELD_RU = {
    "tcp.stream": "идентификатор потока TCP",
    "udp.stream": "идентификатор потока UDP",
    "tcp.flags": "управляющие флаги TCP",
    "tcp.window_size_value": "объявленный размер окна TCP",
    "tcp.len": "длина полезных данных TCP",
    "udp.length": "длина UDP-дейтаграммы",
    "ip.ttl": "время жизни пакета IPv4",
    "ipv6.hlim": "лимит переходов IPv6",
    "arp.opcode": "код операции ARP",
    "dns.qry.type": "тип DNS-записи в запросе",
    "dns.flags.rcode": "код результата DNS-ответа",
    "tls.record.version": "версия протокола в TLS record",
    "tls.handshake.type": "тип сообщения TLS handshake",
    "http.host": "имя веб-хоста из HTTP",
    "http.request.method": "метод HTTP-запроса",
    "http.request.uri": "путь/URI HTTP-запроса",
    "http.response.code": "код HTTP-ответа",
    "quic.version": "версия QUIC",
    "icmp.type": "тип сообщения ICMP",
    "icmpv6.type": "тип сообщения ICMPv6",
    "wlan.sa": "MAC-адрес отправителя кадра Wi-Fi",
    "wlan.da": "MAC-адрес получателя кадра Wi-Fi",
    "wlan.bssid": "BSSID точки доступа Wi-Fi",
    "wlan.fc.type_subtype": "тип и подтип кадра IEEE 802.11",
    "wlan.fc.protected": "признак защищённого кадра Wi-Fi",
    "wlan.seq": "номер последовательности кадра Wi-Fi",
    "radiotap.dbm_antsignal": "уровень принятого радиосигнала",
    "radiotap.channel.freq": "частота радиоканала",
    "eapol.type": "тип сообщения EAPOL",
}

CLASS_RU = {
    "critical": "критические признаки повреждения/ошибки; требуется проверка кадра",
    "warning": "транспортное предупреждение; само по себе не означает атаку",
    "plaintext": "протокол обычно передаёт данные без шифрования",
    "unclassified_payload": "данные не распознаны; это не доказывает ни шифрование, ни вредоносность",
    "arp": "обнаружение/разрешение канальных адресов",
    "dns": "служба доменных имён",
    "dhcp": "выдача сетевой конфигурации",
    "tls": "защищённый транспорт; содержимое доступно только при наличии подходящих ключей",
    "http": "веб-трафик",
    "icmp": "служебный сетевой обмен",
    "discovery": "обнаружение сетевых устройств",
    "services": "сетевые службы",
    "secure": "защищённый удалённый доступ",
    "transport": "транспортный обмен",
    "normal": "обычный/не классифицированный отдельно обмен",
}


def _endpoint(address: str, port: int | None, mac: str = "") -> str:
    value = address or "адрес не определён"
    if port is not None:
        value += f":{port}"
    if mac:
        value += f" [MAC {mac}]"
    return value


def explain_packet(row: dict) -> str:
    """Render one captured frame as a deterministic Russian evidence statement."""
    number = row.get("number")
    timestamp = str(row.get("time") or "время не определено")
    source = _endpoint(row.get("src", ""), row.get("src_port"), row.get("src_mac", ""))
    destination = _endpoint(row.get("dst", ""), row.get("dst_port"), row.get("dst_mac", ""))
    protocol = str(row.get("protocol") or "UNKNOWN").lower()
    raw_stack = str(row.get("protocol_stack") or "")
    layers = [
        PROTOCOL_RU.get(part.lower(), f"{part} (описание в словаре отсутствует)")
        for part in raw_stack.split(":") if part
    ]
    classification = CLASS_RU.get(
        str(row.get("category") or classify_packet(row)),
        "категория не определена",
    )

    pieces = [
        f"КАДР {number if number is not None else '?'}",
        f"время: {timestamp}",
        f"источник: {source}",
        f"назначение: {destination}",
        f"протокол верхнего уровня: {PROTOCOL_RU.get(protocol, protocol)}",
        f"длина: {int(row.get('length') or 0)} байт",
        f"классификация: {classification}",
    ]
    if layers:
        pieces.append("стек протоколов: " + " → ".join(layers))
    if row.get("arp_src_ip") or row.get("arp_dst_ip"):
        pieces.append(
            "ARP: "
            f"источник={row.get('arp_src_ip') or '?'} / {row.get('arp_src_mac') or '?'}; "
            f"назначение={row.get('arp_dst_ip') or '?'} / {row.get('arp_dst_mac') or '?'}"
        )
    if row.get("dns_names"):
        pieces.append("DNS-имена: " + ", ".join(map(str, row["dns_names"])))
    if row.get("tls_names"):
        pieces.append("TLS SNI: " + ", ".join(map(str, row["tls_names"])))
    if row.get("http_hosts"):
        pieces.append("HTTP Host: " + ", ".join(map(str, row["http_hosts"])))
    if row.get("http_methods"):
        pieces.append("HTTP-методы: " + ", ".join(map(str, row["http_methods"])))
    if row.get("http_status"):
        pieces.append("HTTP-коды ответа: " + ", ".join(map(str, row["http_status"])))
    if row.get("http_uris"):
        pieces.append("HTTP URI: " + ", ".join(map(str, row["http_uris"])))
    if row.get("dns_query_types"):
        pieces.append("типы DNS-запросов: " + ", ".join(map(str, row["dns_query_types"])))
    if row.get("dns_response_codes"):
        pieces.append("коды DNS-ответов: " + ", ".join(map(str, row["dns_response_codes"])))
    if row.get("tls_versions"):
        pieces.append("версии TLS в записях: " + ", ".join(map(str, row["tls_versions"])))
    if row.get("tls_handshake_types"):
        pieces.append("типы TLS handshake: " + ", ".join(map(str, row["tls_handshake_types"])))
    if row.get("quic_versions"):
        pieces.append("версии QUIC: " + ", ".join(map(str, row["quic_versions"])))
    if row.get("tcp_flags"):
        pieces.append(f"TCP-флаги: {row['tcp_flags']}")
    if row.get("ttl"):
        pieces.append(f"TTL / Hop Limit: {row['ttl']}")
    if row.get("tcp_window"):
        pieces.append(f"TCP window: {row['tcp_window']}")
    if row.get("tcp_payload_length"):
        pieces.append(f"полезная нагрузка TCP: {row['tcp_payload_length']} байт")
    if row.get("udp_length"):
        pieces.append(f"длина UDP-дейтаграммы: {row['udp_length']} байт")
    if row.get("icmp_type"):
        pieces.append(f"тип ICMP: {row['icmp_type']}")
    if row.get("arp_opcode"):
        pieces.append(f"операция ARP: {row['arp_opcode']}")
    if row.get("wlan_sa") or row.get("wlan_da") or row.get("wlan_bssid"):
        pieces.append(
            "Wi-Fi: "
            f"SA={row.get('wlan_sa') or '?'} "
            f"DA={row.get('wlan_da') or '?'} "
            f"BSSID={row.get('wlan_bssid') or '?'} "
            f"subtype={row.get('wlan_subtype') or '?'} "
            f"protected={row.get('wlan_protected') or '?'} "
            f"sequence={row.get('wlan_sequence') or '?'}"
        )
    if row.get("eapol_type"):
        pieces.append(f"EAPOL type: {row['eapol_type']}")
    if row.get("wifi_signal") not in (None, ""):
        pieces.append(f"уровень радиосигнала: {row['wifi_signal']} dBm")
    if row.get("wifi_frequency") not in (None, ""):
        pieces.append(f"частота Wi-Fi: {row['wifi_frequency']} МГц")
    if row.get("stream_id") not in (None, ""):
        pieces.append(f"номер потока: {row['stream_id']}")
    if row.get("info"):
        pieces.append("сводка dissector: " + str(row["info"]).replace("\n", " ")[:700])
    raw_fields = row.get("decoded_fields") or {}
    if isinstance(raw_fields, dict):
        extra_lines = []
        for field_name, field_value in raw_fields.items():
            if field_value in (None, ""):
                continue
            label = FIELD_RU.get(str(field_name), "дополнительное поле dissector без словаря")
            values = str(field_value).replace("\n", " ").replace("\r", " ")
            extra_lines.append(f"{label} [{field_name}] = {values[:500]}")
        if extra_lines:
            pieces.append("ПОЛЯ DISSECTOR: " + " ; ".join(extra_lines))
    return " | ".join(pieces)
