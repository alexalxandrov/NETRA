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
    "lldp": "LLDP — объявление имени и возможностей соседнего сетевого устройства",
    "cdp": "CDP — объявление соседнего устройства Cisco",
    "snmp": "SNMP — управление и описание сетевого оборудования",
    "mqtt": "MQTT — обмен сообщениями publish/subscribe для IoT",
    "ntp": "NTP — синхронизация времени",
    "stun": "STUN — определение сетевого адреса для NAT traversal",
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
    "http.user_agent": "идентификатор HTTP-клиента User-Agent",
    "http.request.version": "версия HTTP-запроса",
    "http.server": "идентификатор HTTP-сервера",
    "http.content_type": "тип содержимого HTTP-ответа",
    "tls.handshake.extensions_alpn_str": "согласуемый прикладной протокол TLS ALPN",
    "tls.handshake.extensions.supported_version": "версии TLS, поддерживаемые клиентом",
    "dhcp.option.hostname": "имя DHCP-клиента",
    "dhcp.option.vendor_class_id": "класс производителя DHCP-клиента",
    "dhcp.type": "тип DHCP-сообщения",
    "dns.a": "IPv4-адрес в DNS-ответе",
    "dns.aaaa": "IPv6-адрес в DNS-ответе",
    "nbns.name": "имя NetBIOS в локальной сети",
    "ftp.request.command": "команда FTP без её аргументов",
    "ssh.protocol": "версия протокола SSH в баннере",
    "smb2.cmd": "тип команды SMB2",
    "sip.Method": "метод сигнализации SIP",
}

CLASS_RU = {
    "wifi_management": "управляющий кадр Wi-Fi",
    "wifi_control": "служебный кадр управления доступом Wi-Fi",
    "wifi_data": "кадр данных Wi-Fi без признака защиты",
    "wifi_encrypted": "защищённый кадр данных Wi-Fi",
    "wifi_authentication": "кадр аутентификации Wi-Fi/EAPOL",
    "critical": "критические признаки повреждения/ошибки; требуется проверка кадра",
    "warning": "транспортное предупреждение; само по себе не означает атаку",
    "plaintext": "протокол обычно передаёт данные без шифрования",
    "unclassified_payload": "данные не распознаны; это не доказывает ни шифрование, ни вредоносность",
    "wifi_encrypted": "802.11 DATA с установленным битом Protected; содержимое закрыто канальным шифрованием без ключа",
    "wifi_data": "802.11 DATA без установленного бита Protected; доступная часть полезной нагрузки передана dissector",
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



def _safe_text(value: object, limit: int = 300) -> str:
    return " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split())[:limit]


def summarize_packet_activity(row: dict) -> str | None:
    """Describe observable application actions without exposing credentials or payload bodies."""
    source = _safe_text(row.get("src") or row.get("wlan_sa") or row.get("src_mac"), 80)
    destination = _safe_text(row.get("dst") or row.get("wlan_da") or row.get("dst_mac"), 80)
    stack = str(row.get("protocol_stack") or "").lower().split(":")
    if "wlan" in stack:
        frame_type = str(row.get("wlan_fc_type") or "").strip()
        raw_subtype = str(row.get("wlan_subtype") or "").strip()
        subtype_names = {
            0: "Association Request", 1: "Association Response",
            2: "Reassociation Request", 3: "Reassociation Response",
            4: "Probe Request", 5: "Probe Response", 8: "Beacon",
            10: "Disassociation", 11: "Authentication", 12: "Deauthentication",
            13: "Action",
        }
        try:
            subtype_number = int(raw_subtype, 16) & 0x0f
        except ValueError:
            subtype_number = -1
        action = subtype_names.get(subtype_number, f"subtype {raw_subtype or '?'}")
        bssid = _safe_text(row.get("wlan_bssid") or "BSSID unknown", 40)
        ssid = _safe_text(row.get("wlan_ssid") or "", 80)
        if frame_type == "0":
            suffix = f" SSID={ssid}" if ssid else ""
            return f"Wi-Fi MANAGEMENT: {action}; transmitter={source}; BSSID={bssid}{suffix}"
        if frame_type == "1":
            return f"Wi-Fi CONTROL: {action}; transmitter/receiver={source}->{destination}; BSSID={bssid}"
        if frame_type == "2":
            if str(row.get("wlan_protected") or "") in {"1", "true", "True"}:
                return f"Wi-Fi DATA: {source}->{destination}; BSSID={bssid}; payload защищён и без ключа не раскрывается"
            return f"Wi-Fi DATA: {source}->{destination}; BSSID={bssid}; содержимое не интерпретировано dissector"
        if "eapol" in stack:
            return f"Wi-Fi EAPOL: кадр процедуры аутентификации между {source} и {destination}"
        return f"Wi-Fi: тип кадра={frame_type or '?'}; {source}->{destination}; BSSID={bssid}"
    if row.get("protocol") == "ssdp" or "ssdp" in stack:
        method = _safe_text(", ".join(row.get("http_methods") or []), 60)
        target = _safe_text(", ".join(row.get("http_uris") or []), 100)
        info = _safe_text(row.get("info") or "", 120)
        observed = method or (info.split(" ", 1)[0] if info else "SSDP")
        return f"UPnP/SSDP: {source} {observed} {target}".strip()
    if "llmnr" in stack and row.get("dns_names"):
        return f"LLMNR: {source} запросил локальное имя {_safe_text(', '.join(row['dns_names']), 180)}"
    if row.get("lldp_system_names") or row.get("lldp_system_descriptions"):
        return (
            f"LLDP: соседнее устройство {source}; "
            f"имя={_safe_text(', '.join(row.get('lldp_system_names') or []), 120)}; "
            f"описание={_safe_text(', '.join(row.get('lldp_system_descriptions') or []), 160)}"
        )
    if row.get("cdp_device_ids") or row.get("cdp_platforms"):
        return (
            f"CDP: устройство {source}; ID={_safe_text(', '.join(row.get('cdp_device_ids') or []), 100)}; "
            f"platform={_safe_text(', '.join(row.get('cdp_platforms') or []), 100)}"
        )
    if row.get("dhcp_hostnames") or row.get("dhcp_vendor_classes"):
        return (
            f"DHCP: {source}; hostname={_safe_text(', '.join(row.get('dhcp_hostnames') or []), 100)}; "
            f"vendor-class={_safe_text(', '.join(row.get('dhcp_vendor_classes') or []), 120)}; "
            f"type={_safe_text(', '.join(row.get('dhcp_message_types') or []), 40)}"
        )
    if row.get("mqtt_types") or row.get("mqtt_client_ids"):
        return (
            f"MQTT: {source}->{destination}; type={_safe_text(', '.join(row.get('mqtt_types') or []), 40)}; "
            f"client-id={_safe_text(', '.join(row.get('mqtt_client_ids') or []), 100)}"
        )
    if row.get("snmp_names") or row.get("snmp_oids") or row.get("snmp_strings"):
        return (
            f"SNMP: {source}->{destination}; name={_safe_text(', '.join(row.get('snmp_names') or []), 100)}; "
            f"OIDs={_safe_text(', '.join(row.get('snmp_oids') or []), 120)}; "
            f"values={_safe_text(', '.join(row.get('snmp_strings') or []), 160)}"
        )
    if row.get("ftp_commands"):
        return f"FTP: {source} выполнил команду { _safe_text(', '.join(row['ftp_commands']), 80) }"
    if row.get("smb2_commands"):
        return f"SMB2: {source}->{destination}; command-id={_safe_text(', '.join(row['smb2_commands']), 40)}"
    if row.get("ssh_versions"):
        return f"SSH: {source}->{destination}; объявлена версия { _safe_text(', '.join(row['ssh_versions']), 100) }"
    if row.get("sip_methods"):
        return f"SIP: {source}->{destination}; метод { _safe_text(', '.join(row['sip_methods']), 40) }"
    if row.get("ntp_modes"):
        return f"NTP: {source}->{destination}; mode={_safe_text(', '.join(row['ntp_modes']), 40)}"
    if row.get("stun_types"):
        return f"STUN: {source}->{destination}; type={_safe_text(', '.join(row['stun_types']), 80)}"
    if row.get("http_methods"):
        method = _safe_text(row["http_methods"][0], 20)
        host = _safe_text((row.get("http_hosts") or ["?"])[0], 120)
        uri = _safe_text((row.get("http_uris") or ["/"])[0].split("?", 1)[0], 160)
        return f"HTTP: {source} -> {host} — {method} {uri}"
    if row.get("dns_names"):
        name = _safe_text(", ".join(row["dns_names"]), 180)
        answers = _safe_text(", ".join(row.get("dns_answers") or []), 180)
        if row.get("dns_response"):
            suffix = f" -> {answers}" if answers else ""
            return f"DNS: сервер {source} отправил ответ для {name}{suffix}"
        suffix = f"; ответ в кадре: {answers}" if answers else ""
        return f"DNS: клиент {source} запросил {name}{suffix}"
    if row.get("nbns_names"):
        return f"NetBIOS: {source} запросил локальное имя {_safe_text(', '.join(row['nbns_names']), 180)}"
    if row.get("dhcp_hostnames") or row.get("dhcp_message_types"):
        name = _safe_text(", ".join(row.get("dhcp_hostnames") or []), 100)
        kind = _safe_text(", ".join(row.get("dhcp_message_types") or []), 60)
        return f"DHCP: клиент {source} объявил имя {name or '?'}; тип сообщения {kind or '?'}"
    if row.get("ftp_commands"):
        return f"FTP: {source} -> {destination}; команда {_safe_text(', '.join(row['ftp_commands']), 80)}"
    if row.get("smb2_commands"):
        names = {
            0: "NEGOTIATE", 1: "SESSION_SETUP", 2: "LOGOFF", 3: "TREE_CONNECT",
            4: "TREE_DISCONNECT", 5: "CREATE", 6: "CLOSE", 7: "FLUSH",
            8: "READ", 9: "WRITE", 10: "LOCK", 11: "IOCTL", 12: "CANCEL",
            13: "ECHO", 14: "QUERY_DIRECTORY", 15: "CHANGE_NOTIFY",
            16: "QUERY_INFO", 17: "SET_INFO", 18: "OPLOCK_BREAK",
        }
        commands = []
        for value in row["smb2_commands"]:
            try:
                code = int(str(value), 0)
            except ValueError:
                commands.append(str(value))
            else:
                commands.append(names.get(code, f"SMB2 command {code}"))
        return f"SMB2: {source} -> {destination}; операция {', '.join(commands)}"
    if row.get("sip_methods"):
        return f"SIP: {source} -> {destination}; метод {_safe_text(', '.join(row['sip_methods']), 60)}"
    if row.get("tls_names"):
        name = _safe_text(", ".join(row["tls_names"]), 160)
        alpn = _safe_text(", ".join(row.get("tls_alpn") or []), 80)
        return f"TLS: {source} установил/начал защищённое соединение с {name}; ALPN={alpn or 'не определён'}"
    if row.get("ssh_versions"):
        return f"SSH: {source} объявил версию протокола {_safe_text(', '.join(row['ssh_versions']), 100)}"
    if row.get("category") == "wifi_encrypted":
        bssid = _safe_text(row.get("wlan_bssid"), 40)
        return f"Wi-Fi: {source} передал защищённый DATA-кадр через BSSID {bssid or '?'}; приложение не видно без ключа"
    return None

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
        safe_uris = [str(value).split("?", 1)[0] for value in row["http_uris"]]
        pieces.append("HTTP URI без query-параметров: " + ", ".join(safe_uris))
    if row.get("http_user_agents"):
        pieces.append("HTTP User-Agent: " + ", ".join(map(str, row["http_user_agents"])))
    if row.get("http_servers"):
        pieces.append("HTTP Server: " + ", ".join(map(str, row["http_servers"])))
    if row.get("http_content_types"):
        pieces.append("HTTP Content-Type: " + ", ".join(map(str, row["http_content_types"])))
    if row.get("tls_alpn"):
        pieces.append("TLS ALPN: " + ", ".join(map(str, row["tls_alpn"])))
    if row.get("dhcp_hostnames"):
        pieces.append("DHCP hostname: " + ", ".join(map(str, row["dhcp_hostnames"])))
    activity = summarize_packet_activity(row)
    if activity:
        pieces.append("ДЕЙСТВИЕ: " + activity)
    if row.get("category") == "wifi_encrypted":
        pieces.append("DATA: защищённый Wi-Fi-кадр (бит Protected установлен); без соответствующего WPA/WEP-ключа и контекста handshake содержимое приложения не читается.")
    elif row.get("protocol") == "data" and row.get("category") == "unclassified_payload":
        pieces.append("DATA: верхний протокол не распознан. Возможны нестандартный порт, неполный поток, шифрование или отсутствие dissector; это не означает атаку.")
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
        info_text = " ".join(str(row["info"]).replace("\r", " ").replace("\n", " ").split())
        if row.get("http_methods") and "?" in info_text:
            info_text = info_text.split("?", 1)[0] + " [query omitted]"
        if row.get("ftp_commands"):
            info_text = "FTP command metadata; arguments omitted"
        pieces.append("сводка dissector: " + info_text[:700])
    raw_fields = row.get("decoded_fields") or {}
    if isinstance(raw_fields, dict):
        extra_lines = []
        for field_name, field_value in raw_fields.items():
            if field_value in (None, ""):
                continue
            label = FIELD_RU.get(str(field_name), "дополнительное поле dissector без словаря")
            values = str(field_value).replace("\n", " ").replace("\r", " ")
            if str(field_name) == "http.request.uri":
                values = values.split("?", 1)[0] + (" [query omitted]" if "?" in values else "")
            extra_lines.append(f"{label} [{field_name}] = {values[:500]}")
        if extra_lines:
            pieces.append("ПОЛЯ DISSECTOR: " + " ; ".join(extra_lines))
    decoded_fields = row.get("decoded_fields") or {}
    sensitive_markers = ("password", "passwd", "cookie", "authorization", "credential", "secret", "token")
    for field, raw_value in decoded_fields.items():
        if raw_value in (None, "") or any(marker in field.lower() for marker in sensitive_markers):
            continue
        value = str(raw_value)
        if field == "http.request.uri":
            value = value.split("?", 1)[0]
        value = _safe_text(value, 180)
        if value:
            pieces.append(f"доп. поле {field}: {value}")
    if row.get("wlan_ssid"):
        pieces.append("Wi-Fi SSID: " + _safe_text(row.get("wlan_ssid"), 80))
    if row.get("wlan_bssid"):
        pieces.append("Wi-Fi BSSID: " + _safe_text(row.get("wlan_bssid"), 40))
    if row.get("wlan_protected"):
        pieces.append("Wi-Fi Protected: " + _safe_text(row.get("wlan_protected"), 12))
    return " | ".join(pieces)
