"""Deterministic device-role and service interpretation from local evidence.

This module is deliberately conservative: it never uses an OUI vendor name alone
as proof of a device type, and its rule score is not a probability.
"""
from __future__ import annotations

import re
from collections import defaultdict


# (transport, port): (canonical name, explanation, operational context)
PORT_KNOWLEDGE = {
    ("tcp", 20): ("FTP-DATA", "Канал передачи данных FTP.", "Проверьте, требуется ли незашифрованная передача файлов."),
    ("tcp", 21): ("FTP", "Передача файлов; классический FTP не защищает учётные данные транспортным шифрованием.", "Проверьте необходимость FTP и наличие защищённой альтернативы."),
    ("tcp", 22): ("SSH", "Зашифрованное удалённое управление и передача файлов.", "Административная поверхность; ограничьте доступ доверенными адресами."),
    ("tcp", 23): ("Telnet", "Удалённая командная строка без встроенного шифрования.", "Высокий приоритет проверки: Telnet обычно раскрывает данные аутентификации в сети."),
    ("tcp", 25): ("SMTP", "Передача электронной почты между почтовыми узлами.", "Проверьте назначение узла и ограничения relay."),
    ("tcp", 53): ("DNS", "Обслуживание запросов доменных имён.", "DNS может раскрывать внутреннюю структуру имён и адресов."),
    ("tcp", 80): ("HTTP", "Веб-служба без TLS на уровне HTTP.", "Проверьте, перенаправляет ли служба пользователей на HTTPS."),
    ("udp", 53): ("DNS", "Обычный DNS-запрос/ответ поверх UDP.", "DNS может раскрывать внутреннюю структуру имён и адресов."),
    ("udp", 67): ("DHCP-server", "Выдача IPv4-конфигурации клиентам.", "Проверьте, что DHCP-сервер относится к доверенному сегменту."),
    ("udp", 68): ("DHCP-client", "Клиентская сторона получения IPv4-конфигурации.", "Обычно это клиентская роль, а не серверная экспозиция."),
    ("udp", 69): ("TFTP", "Простая передача файлов по UDP без встроенного шифрования.", "Проверьте доступность и отсутствие чувствительных файлов."),
    ("tcp", 88): ("Kerberos", "Служба сетевой аутентификации Kerberos.", "Проверьте доменную роль и границы доверия."),
    ("tcp", 110): ("POP3", "Получение почты по POP3.", "Без TLS содержимое и аутентификация могут передаваться открыто."),
    ("tcp", 111): ("RPCbind", "Каталогизация RPC-служб, часто связанных с Unix/NFS.", "Проверьте доступность RPC только из нужных сетей."),
    ("udp", 123): ("NTP", "Синхронизация системного времени.", "Проверьте, что сервер времени не открыт для нежелательных сетей."),
    ("tcp", 135): ("MSRPC", "Microsoft RPC Endpoint Mapper.", "Служебная Windows-поверхность; ограничьте доступ по сегментам."),
    ("udp", 137): ("NetBIOS-NS", "Разрешение имён NetBIOS.", "Может раскрывать локальные имена узлов."),
    ("udp", 138): ("NetBIOS-DGM", "Датаграммная служба NetBIOS.", "Устаревшая локальная служба; проверьте необходимость."),
    ("tcp", 139): ("NetBIOS-SSN", "Сеансовая служба NetBIOS, часто связана с SMB.", "Файловые службы следует ограничивать доверенным сегментом."),
    ("tcp", 143): ("IMAP", "Доступ к почтовым ящикам.", "Без TLS содержимое и аутентификация могут передаваться открыто."),
    ("udp", 161): ("SNMP", "Мониторинг и управление сетевыми устройствами.", "Проверьте версию SNMP, режим доступа и отсутствие публичных community strings."),
    ("udp", 162): ("SNMP-trap", "Получение уведомлений SNMP от сетевых устройств.", "Проверьте, какие узлы могут отправлять traps."),
    ("tcp", 179): ("BGP", "Обмен маршрутами между автономными системами.", "Маршрутизирующая поверхность; проверьте соседей и фильтрацию маршрутов."),
    ("tcp", 389): ("LDAP", "Каталоговая служба LDAP.", "Проверьте требование TLS/StartTLS и границы доступа."),
    ("tcp", 443): ("HTTPS", "Веб-служба поверх TLS.", "TLS защищает транспорт, но сам факт HTTPS не подтверждает безопасность приложения."),
    ("tcp", 445): ("SMB", "Общий доступ к файлам, принтерам и службам Windows.", "Проверьте сегментацию и запрет доступа из недоверенных сетей."),
    ("tcp", 465): ("SMTPS", "Передача почты с TLS.", "Проверьте назначение и политику TLS."),
    ("tcp", 500): ("IKE", "Согласование параметров IPsec VPN.", "Проверьте, должен ли VPN-шлюз быть доступен из данного сегмента."),
    ("tcp", 515): ("LPD/LPR", "Сетевая печать через Line Printer Daemon.", "Проверьте, что печать доступна только нужным клиентам."),
    ("udp", 514): ("Syslog", "Передача системных журналов.", "Обычный UDP Syslog не обеспечивает шифрование или подтверждение доставки."),
    ("tcp", 548): ("AFP", "Apple Filing Protocol — общий доступ к файлам Apple.", "Проверьте необходимость устаревшей файловой службы."),
    ("tcp", 554): ("RTSP", "Управление потоковой передачей аудио/видео.", "Может указывать на видеоустройство, но один порт не доказывает тип оборудования."),
    ("tcp", 587): ("SMTP Submission", "Приём исходящей почты от почтовых клиентов.", "Проверьте обязательность аутентификации и TLS."),
    ("tcp", 631): ("IPP", "Internet Printing Protocol — сетевая печать.", "Проверьте, кому разрешено управлять очередями печати."),
    ("tcp", 636): ("LDAPS", "LDAP поверх TLS.", "Проверьте сертификат и границы доступа к каталогу."),
    ("tcp", 873): ("rsync", "Синхронизация файлов rsync.", "Проверьте разрешённые модули и права доступа."),
    ("tcp", 902): ("VMware", "Служебный порт экосистемы VMware ESXi/vSphere.", "Может указывать на виртуализационную инфраструктуру; уточните по баннеру/описанию."),
    ("tcp", 993): ("IMAPS", "Доступ к почте IMAP поверх TLS.", "TLS защищает транспорт, но не подтверждает корректность конфигурации."),
    ("tcp", 995): ("POP3S", "Доступ к почте POP3 поверх TLS.", "TLS защищает транспорт, но не подтверждает корректность конфигурации."),
    ("tcp", 1080): ("SOCKS", "Прокси-служба SOCKS.", "Проверьте аутентификацию и запрет открытого relay."),
    ("tcp", 1433): ("Microsoft SQL Server", "Служба базы данных Microsoft SQL Server.", "База данных обычно не должна быть доступна из пользовательских/гостевых сегментов."),
    ("tcp", 1521): ("Oracle Listener", "Сетевой listener Oracle Database.", "Проверьте доступность только от доверенных приложений."),
    ("tcp", 1883): ("MQTT", "Брокер/служба обмена сообщениями IoT по TCP.", "Проверьте аутентификацию, ACL и границы IoT-сегмента."),
    ("tcp", 1900): ("SSDP/UPnP", "Обнаружение UPnP-устройств; обычно используется UDP, TCP-вариант может быть реализацией устройства.", "Обнаружение UPnP может раскрывать тип и возможности устройств."),
    ("udp", 1900): ("SSDP/UPnP", "Локальное обнаружение UPnP-устройств.", "Ограничьте multicast discovery нужным локальным сегментом."),
    ("tcp", 2049): ("NFS", "Сетевой доступ к файловым системам Unix/Linux.", "Проверьте экспортируемые каталоги и ограничения по клиентам."),
    ("tcp", 2375): ("Docker API", "API управления Docker без TLS в типовой конфигурации этого порта.", "Критически чувствительный административный интерфейс; проверьте, что он не доступен из недоверенных сетей."),
    ("tcp", 2376): ("Docker API TLS", "API управления Docker с TLS.", "Административный интерфейс; проверьте клиентскую аутентификацию и ACL."),
    ("tcp", 3000): ("HTTP application", "Веб-приложение или панель на альтернативном порту.", "Назначение не определяется одним портом; проверьте HTTP-заголовки и владельца службы."),
    ("tcp", 3306): ("MySQL/MariaDB", "Служба базы данных MySQL/MariaDB.", "База данных обычно не должна быть доступна из пользовательских/гостевых сегментов."),
    ("tcp", 3389): ("RDP", "Удалённый рабочий стол Microsoft.", "Административная поверхность; ограничьте доступ и проверьте MFA/шлюз."),
    ("tcp", 3478): ("STUN/TURN", "Служба обнаружения NAT/ретрансляции медиасеансов.", "Может быть частью VoIP/видеосвязи; уточните по протоколу."),
    ("tcp", 5000): ("HTTP application", "Веб-приложение на альтернативном порту.", "Проверьте владельца службы и необходимость внешней доступности."),
    ("tcp", 502): ("Modbus/TCP", "Промышленный протокол управления технологическими устройствами.", "Критическая OT-поверхность; не сканируйте и не изменяйте без согласования с владельцем процесса."),
    ("tcp", 5060): ("SIP", "Сигнализация VoIP-телефонии.", "Может раскрывать телефонную инфраструктуру; проверьте ограничения доступа."),
    ("tcp", 5061): ("SIP-TLS", "SIP-сигнализация поверх TLS.", "Проверьте сертификат и доступность SIP-шлюза."),
    ("udp", 5353): ("mDNS", "Многоадресное локальное обнаружение устройств и служб.", "Раскрывает локальные имена и объявленные сервисы."),
    ("udp", 5355): ("LLMNR", "Локальное разрешение имён Windows/совместимых систем.", "Может быть небезопасным fallback-механизмом разрешения имён."),
    ("tcp", 5432): ("PostgreSQL", "Служба базы данных PostgreSQL.", "База данных обычно не должна быть доступна из пользовательских/гостевых сегментов."),
    ("tcp", 5900): ("VNC", "Удалённый графический доступ.", "Проверьте шифрование, аутентификацию и ограничения по источникам."),
    ("tcp", 5985): ("WinRM-HTTP", "Удалённое управление Windows по HTTP.", "Административная поверхность; используйте доверенные сети и защищённую конфигурацию."),
    ("tcp", 5986): ("WinRM-HTTPS", "Удалённое управление Windows по HTTPS.", "Административная поверхность; проверьте сертификат и ACL."),
    ("tcp", 6379): ("Redis", "Сервер in-memory key-value хранилища Redis.", "Проверьте bind, ACL и отсутствие доступа из недоверенных сетей."),
    ("tcp", 6443): ("Kubernetes API", "API Kubernetes control plane.", "Критически чувствительный административный интерфейс кластера."),
    ("tcp", 8006): ("Proxmox VE", "Веб-интерфейс управления Proxmox VE.", "Административная панель виртуализации; ограничьте доступ."),
    ("tcp", 8080): ("HTTP alternate", "HTTP-служба на альтернативном порту; часто приложение или прокси.", "Проверьте владельца службы, аутентификацию и необходимость публикации."),
    ("tcp", 8443): ("HTTPS alternate", "HTTPS-служба на альтернативном порту; часто панель или приложение.", "Проверьте владельца службы и ограничения административного доступа."),
    ("tcp", 8883): ("MQTT-TLS", "MQTT поверх TLS.", "Проверьте сертификаты, аутентификацию и ACL брокера."),
    ("tcp", 9000): ("HTTP/API alternate", "Альтернативная веб-служба или API.", "Назначение уточняется по баннеру/HTTP-ответу."),
    ("tcp", 9090): ("Monitoring/Web", "Веб-интерфейс мониторинга или метрик.", "Проверьте, не раскрывает ли интерфейс внутренние метрики без аутентификации."),
    ("tcp", 9100): ("JetDirect/RAW printing", "Потоковая сетевая печать RAW/JetDirect.", "Печать обычно следует ограничивать доверенными клиентами."),
    ("tcp", 9200): ("Elasticsearch HTTP", "HTTP API Elasticsearch.", "Может раскрывать индексы и данные; проверьте аутентификацию и bind."),
    ("tcp", 9418): ("Git protocol", "Передача Git-репозиториев по нативному протоколу.", "Проверьте, действительно ли нужен анонимный доступ."),
    ("tcp", 10000): ("Webmin", "Веб-панель администрирования Webmin (если подтверждено баннером).", "Административная панель; порт сам по себе не подтверждает Webmin."),
    ("tcp", 11211): ("Memcached", "Кэш Memcached.", "Проверьте доступность и отсутствие открытого UDP/TCP сервиса."),
    ("tcp", 27017): ("MongoDB", "Служба базы данных MongoDB.", "База данных обычно не должна быть доступна из пользовательских/гостевых сегментов."),
    ("udp", 47808): ("BACnet/IP", "Промышленный протокол автоматизации зданий.", "Сегментируйте OT/BMS и не выполняйте активные проверки без согласования."),
    ("tcp", 4840): ("OPC UA", "Промышленный протокол OPC Unified Architecture.", "Критическая OT-поверхность; используйте только согласованные пассивные/безопасные проверки."),
    ("tcp", 20000): ("DNP3", "Промышленный протокол телеметрии и управления.", "Критическая OT-поверхность; активные проверки требуют отдельного согласования."),
    ("tcp", 2404): ("IEC 60870-5-104", "Промышленный протокол телеуправления и телеметрии.", "Критическая OT-поверхность; активные проверки требуют отдельного согласования."),
}

SERVICE_ALIASES = {
    "http": ("HTTP", "Веб-запросы и ответы без обязательного шифрования.", "Проверьте HTTPS и заголовки безопасности."),
    "https": ("HTTPS", "Веб-служба поверх TLS.", "TLS не подтверждает безопасность самого приложения."),
    "ssh": ("SSH", "Зашифрованное удалённое управление.", "Ограничьте административный доступ."),
    "microsoft-ds": ("SMB", "Файловый и принтерный общий доступ Windows.", "Ограничьте доступ доверенными сегментами."),
    "smb": ("SMB", "Файловый и принтерный общий доступ.", "Ограничьте доступ доверенными сегментами."),
    "ms-wbt-server": ("RDP", "Удалённый рабочий стол Windows.", "Ограничьте доступ и проверьте MFA/шлюз."),
    "domain": ("DNS", "Служба доменных имён.", "Проверьте scope и рекурсивную доступность."),
    "snmp": ("SNMP", "Мониторинг/управление сетевым оборудованием.", "Проверьте версию и права доступа."),
    "ipp": ("IPP", "Сетевая печать.", "Ограничьте управление очередями."),
    "printer": ("Printing", "Служба сетевой печати.", "Ограничьте доступ доверенными клиентами."),
    "rtsp": ("RTSP", "Управление потоковым видео.", "Уточните тип видеоустройства по дополнительным признакам."),
    "mysql": ("MySQL/MariaDB", "Служба базы данных.", "Ограничьте доступ приложениями и администраторами."),
    "postgresql": ("PostgreSQL", "Служба базы данных.", "Ограничьте доступ приложениями и администраторами."),
    "redis": ("Redis", "Служба key-value хранилища.", "Проверьте ACL и сетевую привязку."),
    "mqtt": ("MQTT", "Обмен сообщениями IoT.", "Проверьте ACL брокера и аутентификацию."),
    "sip": ("SIP", "Сигнализация VoIP.", "Проверьте ограничения доступа к телефонной инфраструктуре."),
    "modbus": ("Modbus", "Промышленный протокол управления.", "Требует OT-сегментации и отдельного разрешения на активные тесты."),
    "bacnet": ("BACnet", "Протокол автоматизации зданий.", "Требует OT/BMS-сегментации."),
    "nfs": ("NFS", "Общий доступ к файловым системам.", "Проверьте экспортируемые ресурсы."),
}

ROLE_LABELS = {
    "wifi_ap": "Точка доступа Wi-Fi",
    "network_equipment": "Сетевое оборудование (маршрутизатор/коммутатор/шлюз)",
    "printer": "Принтер/МФУ",
    "camera": "IP-камера/видеорегистратор",
    "nas": "NAS/файловое хранилище",
    "windows": "Windows-узел",
    "linux": "Linux/Unix-узел",
    "database": "Сервер баз данных",
    "web": "Веб-сервер/веб-служба",
    "voip": "VoIP-телефон/АТС",
    "iot_ot": "IoT/OT-устройство",
    "hypervisor": "Гипервизор/виртуализационный узел",
    "wifi_client": "Wi-Fi-клиент",
}

NETWORK_MARKERS = (
    "router", "gateway", "switch", "firewall", "access point", "wireless",
    "routeros", "mikrotik", "cisco ios", "junos", "juniper", "fortios",
    "fortigate", "arubaos", "openwrt", "edgeos", "unifi", "omada", "opnsense",
    "pfsense", "vyos",
)
PRINTER_MARKERS = (
    "printer", "print server", "laserjet", "officejet", "deskjet", "brother",
    "epson", "canon", "ricoh", "kyocera", "xerox", "lexmark", "hp inc.",
)
CAMERA_MARKERS = (
    "camera", "nvr", "dvr", "hikvision", "dahua", "axis", "uniview",
    "amcrest", "reolink", "onvif", "ipcam",
)
NAS_MARKERS = (
    "nas", "synology", "diskstation", "qnap", "truenas", "freenas",
    "asustor", "terramaster", "netgear readynas",
)
HYPERVISOR_MARKERS = (
    "vmware esxi", "esxi", "vcenter", "vsphere", "proxmox", "pve",
    "hyper-v", "xcp-ng", "xenserver", "citrix hypervisor",
)
VOIP_MARKERS = (
    "voip", "ip phone", "yealink", "grandstream", "polycom", "polycom",
    "mitel", "avaya", "snom", "audiocodes", "asterisk", "freepbx",
)
IOT_MARKERS = (
    "iot", "mqtt", "modbus", "bacnet", "opc ua", "opcua", "dnp3",
    "iec 60870", "iec104", "coap", "knx", "zigbee", "zwave", "z-wave",
)


def _clean(value: object, limit: int = 220) -> str:
    return " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split())[:limit]


def _open_services(services: list[dict]) -> list[dict]:
    result = []
    for service in services or []:
        state = str(service.get("state") or "").lower()
        if state and state != "open":
            continue
        try:
            port = int(service.get("port") or 0)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            result.append(service)
    return result


def _service_definition(service: dict) -> dict:
    protocol = str(service.get("protocol") or "tcp").lower()
    if protocol not in {"tcp", "udp", "sctp"}:
        protocol = "tcp"
    try:
        port = int(service.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    name = _clean(service.get("name"), 60).lower()
    product = _clean(service.get("product"), 100)
    version = _clean(service.get("version"), 80)
    definition = PORT_KNOWLEDGE.get((protocol, port))
    basis = f"{protocol.upper()}/{port}"
    if definition:
        canonical, description, context = definition
        basis += "; база знаний по порту"
    elif name in SERVICE_ALIASES:
        canonical, description, context = SERVICE_ALIASES[name]
        basis += f"; имя службы Nmap={name}"
    else:
        canonical = name or "не определено"
        description = "Служба обнаружена сканером; назначение требует проверки по баннеру и протоколу."
        context = "Один открытый порт или имя службы не доказывают уязвимость."
        basis += f"; имя службы={name or 'unknown'}"
    if product or version:
        basis += "; Nmap product/version присутствует"
    return {
        **service,
        "knowledge_name": canonical,
        "knowledge_description": description,
        "knowledge_context": context,
        "knowledge_basis": basis,
    }


def _fact_index(facts: object) -> dict[str, list[str]]:
    result: dict[str, list[str]] = defaultdict(list)
    for item in facts or []:
        text = _clean(item, 180)
        if "=" not in text:
            result["other"].append(text)
            continue
        key, value = text.split("=", 1)
        key = key.strip().lower()
        if value.strip():
            result[key].append(value.strip())
    return result


def _has_any(text: str, markers: tuple[str, ...]) -> bool:
    return any(marker in text for marker in markers)


def _confidence(points: int, sources: int) -> str:
    if points >= 9 and sources >= 3:
        return "высокая"
    if points >= 5 and sources >= 2:
        return "средняя"
    return "низкая"


def analyze_device_profile(profile: dict) -> dict:
    """Return role candidates and explained service profiles for one MAC/IP profile."""
    services = [_service_definition(item) for item in _open_services(profile.get("services", []))]
    ports = {int(item.get("port") or 0) for item in services}
    names = " ".join(_clean(item.get("name"), 80).lower() for item in services)
    products = " ".join(
        (_clean(item.get("product"), 120) + " " + _clean(item.get("version"), 80)).lower()
        for item in services
    )
    facts = _fact_index(profile.get("hardware_facts", []))
    hostnames = " ".join(_clean(item, 100).lower() for item in profile.get("hostnames", []))
    os_text = " ".join(_clean(item, 160).lower() for item in profile.get("os", []))
    fact_text = " ".join(value.lower() for values in facts.values() for value in values)
    full_text = " ".join((hostnames, os_text, fact_text, names, products))
    roles_seen = " ".join(_clean(item, 100).lower() for item in profile.get("roles", []))

    candidates: dict[str, dict] = {}

    def add(role: str, source: str, points: int, reason: str, observed: str = "") -> None:
        item = candidates.setdefault(role, {"evidence": [], "source_weights": {}})
        item["source_weights"][source] = max(points, item["source_weights"].get(source, 0))
        detail = _clean(reason + (f": {observed}" if observed else ""), 240)
        if detail and detail not in item["evidence"]:
            item["evidence"].append(detail)

    # Wi-Fi AP identity is directly observed from the BSSID role, not inferred from OUI.
    if "точка доступа wi-fi" in roles_seen or "access point" in roles_seen:
        add("wifi_ap", "wifi_observation", 8, "MAC/BSSID наблюдался как точка доступа")
    if "wi-fi-клиент" in roles_seen or "wi-fi клиент" in roles_seen:
        add("wifi_client", "wifi_observation", 4, "MAC наблюдался как Wi-Fi-клиент")

    network_facts = facts.get("lldp_system_descriptions", []) + facts.get("cdp_platforms", []) + facts.get("cdp_software_versions", [])
    if network_facts and _has_any(" ".join(network_facts).lower(), NETWORK_MARKERS):
        add("network_equipment", "lldp_cdp", 6, "LLDP/CDP advertises network platform or role", "; ".join(network_facts[:2]))
    snmp_facts = facts.get("snmp_strings", []) + facts.get("snmp_names", [])
    if snmp_facts and _has_any(" ".join(snmp_facts).lower(), NETWORK_MARKERS):
        add("network_equipment", "snmp", 6, "SNMP system description identifies network equipment", "; ".join(snmp_facts[:2]))
    if _has_any(hostnames, NETWORK_MARKERS):
        add("network_equipment", "hostname", 2, "Hostname contains a network-device marker", hostnames)
    if ports & {161, 162, 179, 830, 8728, 8729} and ports & {22, 23, 80, 443, 8443}:
        add("network_equipment", "service_combination", 3, "Network-management and management-plane services observed", ",".join(map(str, sorted(ports & {22, 23, 80, 443, 161, 162, 179, 830, 8443, 8728, 8729}))))

    printer_text = " ".join((hostnames, fact_text, products))
    if ports & {515, 631, 9100}:
        add("printer", "printing_services", 4, "Printing service port observed", ",".join(map(str, sorted(ports & {515, 631, 9100}))))
    if _has_any(printer_text, PRINTER_MARKERS):
        add("printer", "device_identifiers", 6, "Hostname, service banner or protocol fact contains printer identifier")

    camera_text = " ".join((hostnames, fact_text, products, names))
    if ports & {554, 8554, 10554, 37777} or "rtsp" in names:
        add("camera", "video_services", 4, "RTSP/video service observed", ",".join(map(str, sorted(ports & {554, 8554, 10554, 37777}))))
    if _has_any(camera_text, CAMERA_MARKERS):
        add("camera", "device_identifiers", 6, "Hostname, banner or protocol fact contains video-device identifier")

    storage_text = " ".join((hostnames, fact_text, products))
    if _has_any(storage_text, NAS_MARKERS):
        add("nas", "device_identifiers", 6, "Hostname, banner or protocol fact contains storage-appliance identifier")
    if ports & {2049, 3260, 548}:
        add("nas", "storage_services", 4, "NFS/iSCSI/AFP service observed", ",".join(map(str, sorted(ports & {2049, 3260, 548}))))
    if ports & {445, 2049}:
        add("nas", "file_service_combination", 3, "SMB and NFS both observed on the same profile")

    if "windows" in os_text or "microsoft windows" in os_text:
        add("windows", "os_fingerprint", 5, "Nmap OS fingerprint identifies Windows", os_text)
    dhcp_vendor = " ".join(facts.get("dhcp_vendor_classes", [])).lower()
    if any(token in dhcp_vendor for token in ("msft", "microsoft", "windows")):
        add("windows", "dhcp_vendor_class", 4, "DHCP vendor class is consistent with a Microsoft client", dhcp_vendor)
    if ports & {135, 139, 445, 3389, 5985, 5986}:
        add("windows", "windows_services", 3, "Windows-associated service ports observed", ",".join(map(str, sorted(ports & {135, 139, 445, 3389, 5985, 5986}))))
    if re.search(r"\b(win|windows|desktop|workstation|srv|server|dc)[-_]?\w*", hostnames):
        add("windows", "hostname_pattern", 2, "Hostname resembles a Windows workstation/server naming pattern", hostnames)

    if any(token in os_text for token in ("linux", "unix", "freebsd", "openbsd", "netbsd")):
        add("linux", "os_fingerprint", 5, "Nmap OS fingerprint identifies a Unix-like system", os_text)
    if any(token in hostnames for token in ("ubuntu", "debian", "centos", "fedora", "alpine", "raspberry", "raspbian")):
        add("linux", "hostname_pattern", 3, "Hostname contains a Unix/Linux distribution or platform marker", hostnames)
    if 22 in ports and not candidates.get("windows"):
        add("linux", "ssh_service", 1, "SSH is present; this alone does not identify the operating system")

    if ports & {1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017}:
        add("database", "database_services", 5, "Database or data-store listener observed", ",".join(map(str, sorted(ports & {1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017}))))
    if _has_any(products + " " + names, ("mysql", "mariadb", "postgres", "oracle", "mongodb", "redis", "elasticsearch", "memcached")):
        add("database", "service_banner", 4, "Nmap service name/product identifies a data-store family")

    if ports & {80, 443, 3000, 5000, 8000, 8080, 8443, 9000, 9090} or any(name in names for name in ("http", "https", "http-proxy")):
        add("web", "web_services", 3, "HTTP(S) service observed", ",".join(map(str, sorted(ports & {80, 443, 3000, 5000, 8000, 8080, 8443, 9000, 9090}))))
    if facts.get("http_servers"):
        add("web", "http_banner", 3, "HTTP Server header observed", "; ".join(facts["http_servers"][:2]))

    if ports & {5060, 5061} or "sip" in names:
        add("voip", "sip_service", 4, "SIP signalling service observed", ",".join(map(str, sorted(ports & {5060, 5061}))))
    if _has_any(" ".join((hostnames, fact_text, products)), VOIP_MARKERS):
        add("voip", "device_identifiers", 5, "Hostname, banner or protocol fact contains VoIP identifier")

    industrial_ports = ports & {502, 20000, 2404, 4840, 47808}
    industrial_names = any(token in names for token in ("modbus", "bacnet", "dnp3", "iec", "opc"))
    iot_ports = ports & {1883, 8883, 5683, 5684, 5353}
    if industrial_ports or industrial_names:
        add("iot_ot", "industrial_protocol", 6, "Industrial-control protocol/service observed", ",".join(map(str, sorted(industrial_ports))) or names)
    elif iot_ports or any(token in names for token in ("mqtt", "coap")):
        add("iot_ot", "iot_protocol", 4, "IoT messaging/discovery protocol observed", ",".join(map(str, sorted(iot_ports))) or names)
    if _has_any(" ".join((hostnames, fact_text, products)), IOT_MARKERS):
        add("iot_ot", "device_identifiers", 4, "Hostname, banner or protocol fact contains IoT/OT identifier")

    hypervisor_text = " ".join((hostnames, fact_text, products, names))
    if _has_any(hypervisor_text, HYPERVISOR_MARKERS):
        add("hypervisor", "platform_identifiers", 6, "Hostname, banner or protocol fact identifies a virtualization platform")
    if ports & {902, 903, 8006}:
        add("hypervisor", "virtualization_services", 4, "VMware/Proxmox-associated management port observed", ",".join(map(str, sorted(ports & {902, 903, 8006}))))

    classifications = []
    for role, item in candidates.items():
        weights = item["source_weights"]
        score = sum(weights.values())
        source_count = len(weights)
        confidence = _confidence(score, source_count)
        if role == "wifi_ap" and "wifi_observation" in weights:
            confidence = "высокая"
        classifications.append({
            "role": role,
            "label": ROLE_LABELS[role],
            "rule_score": score,
            "evidence_source_count": source_count,
            "evidence_sources": sorted(weights),
            "confidence": confidence,
            "evidence": sorted(item["evidence"]),
            "score_is_probability": False,
        })
    classifications.sort(key=lambda item: (-item["rule_score"], -item["evidence_source_count"], item["label"]))
    primary = "тип не установлен"
    confidence_text = "недостаточно независимых признаков"
    if classifications:
        best = classifications[0]
        second_score = classifications[1]["rule_score"] if len(classifications) > 1 else 0
        if best["rule_score"] >= 5 and best["rule_score"] - second_score >= 2:
            primary = best["label"]
            confidence_text = (
                f"{best['confidence']}: {best['evidence_source_count']} независимых семейств свидетельств; "
                f"вес правил={best['rule_score']} (не вероятность)"
            )
        elif best["rule_score"] >= 4 and best["evidence_source_count"] >= 2:
            primary = "неоднозначно: " + " / ".join(item["label"] for item in classifications[:2])
            confidence_text = "низкая: несколько конкурирующих гипотез или недостаточно независимых свидетельств"

    return {
        "type_guess": primary,
        "type_confidence": confidence_text,
        "device_classifications": classifications[:8],
        "service_interpretations": services,
        "service_count_interpreted": len(services),
        "service_count_unknown": sum(
            1 for item in services
            if item["knowledge_description"].startswith("Служба обнаружена сканером")
        ),
    }
