"""Optional local Ollama interpretation of NETRA evidence metadata (no cloud APIs)."""
from __future__ import annotations

import ipaddress
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request


def _is_local_endpoint(endpoint: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(endpoint)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False
        host = parsed.hostname.lower()
        if host in {"localhost"} or host.endswith(".local"):
            return True
        address = ipaddress.ip_address(host)
        if address.is_loopback or address.is_private or address.is_link_local:
            return True
        # NetBird/ZeroTier-like CGNAT range (RFC 6598).
        return address in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False


def _evidence_payload(run_tag: str, summary: dict, correlation: dict) -> dict:
    """Send only normalized metadata and bounded event samples; never raw packet bytes."""
    return {
        "run_tag": run_tag,
        "packet_summary": {
            key: summary.get(key)
            for key in (
                "packets", "bytes", "protocols", "classes", "class_bytes",
                "top_flows", "unclassified_flows", "dns_queries", "tls_names",
                "warnings", "port_sweep_hypotheses", "application_activities",
                "activity_samples",
            )
        },
        "wifi_access_points": correlation.get("access_points", [])[:40],
        "devices": correlation.get("devices", [])[:80],
        "cross_source_note": correlation.get("cross_source_note", ""),
    }


def run_local_ai_analysis(
    report, run_tag: str, summary: dict, correlation: dict,
    *, endpoint: str | None = None, model: str | None = None, timeout: int = 180,
) -> str | None:
    endpoint = (endpoint or os.environ.get("NETRA_OLLAMA_URL", "")).strip().rstrip("/")
    model = (model or os.environ.get("NETRA_OLLAMA_MODEL", "")).strip()
    if not endpoint or not model:
        report.write("Локальный AI-анализ отключён: задайте NETRA_OLLAMA_URL и NETRA_OLLAMA_MODEL.")
        return None
    if not _is_local_endpoint(endpoint):
        report.write("AI endpoint отклонён: разрешены только localhost, частная LAN, link-local и RFC6598 mesh-адреса.")
        return None
    url = endpoint if endpoint.endswith("/api/chat") else endpoint + "/api/chat"
    evidence = _evidence_payload(run_tag, summary, correlation)
    payload_text = json.dumps(evidence, ensure_ascii=False, separators=(",", ":"), default=str)
    if len(payload_text) > 90000:
        payload_text = payload_text[:90000]
    system_prompt = (
        "Ты аналитик сетевой телеметрии NETRA. Анализируй только предоставленные факты. "
        "Не придумывай устройства, модели, действия, CVE или причинность. "
        "Для каждого вывода указывай конкретное evidence-поле/поток/кадр и уверенность. "
        "Отделяй наблюдение, интерпретацию и гипотезу. "
        "Если TLS/QUIC/WPA скрывает payload, прямо укажи предел видимости. "
        "Не делай вывод о компрометации только по IP, порту, вендору или объёму трафика. "
        "Ответь по-русски, структурировано и компактно: топология, устройства, действия, "
        "протоколы, аномалии, неизвестное и дальнейшие безопасные проверки."
    )
    request_data = {
        "model": model,
        "stream": True,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": "Коррелируй данные одного запуска NETRA. Полный JSON фактов:\n" + payload_text},
        ],
        "options": {"temperature": 0.1},
    }
    request = urllib.request.Request(
        url, data=json.dumps(request_data).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    report.section("LOCAL AI / OLLAMA EVIDENCE INTERPRETATION")
    report.write(f"Модель: {model}; endpoint: {endpoint}; переданы только метаданные ({len(payload_text):,} символов).")
    print("[AI] Connecting to local Ollama and streaming evidence interpretation...", flush=True)
    chunks: list[str] = []
    started = time.monotonic()
    last_progress = started
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            for raw_line in response:
                if not raw_line.strip():
                    continue
                try:
                    item = json.loads(raw_line.decode("utf-8", "replace"))
                except json.JSONDecodeError:
                    continue
                content = (item.get("message") or {}).get("content") or ""
                if content:
                    chunks.append(content)
                now = time.monotonic()
                if now - last_progress >= 1.5:
                    print(
                        f"\r[AI PROGRESS] {now - started:.1f}s | "
                        f"{sum(len(x) for x in chunks):,} characters",
                        end="", flush=True,
                    )
                    last_progress = now
                if item.get("done"):
                    break
        answer = "".join(chunks).strip()
        if not answer:
            report.write("Локальная модель вернула пустой ответ.")
            return None
        print("\r[AI PROGRESS] complete" + " " * 48, flush=True)
        report.write("Локальная нейросетевая интерпретация завершена; гипотезы требуют проверки.")
        report.write(f"Полный ответ модели ({len(answer):,} символов) сохранён в diagnostics.log.")
        report.write_raw("\n===== LOCAL OLLAMA INTERPRETATION =====\n" + answer[:60000] + "\n")
        print("\nNETRA // LOCAL AI INTERPRETATION")
        print(answer[:18000])
        if len(answer) > 18000:
            print("Полный ответ: diagnostics.log")
        return answer
    except (OSError, urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        report.write(f"Локальный AI-анализ не выполнен: {type(exc).__name__}: {exc}")
        return None
