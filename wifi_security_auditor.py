#!/usr/bin/env python3
"""
Wi-Fi Security Auditor
------------------------
Анализирует настройки текущей Wi-Fi сети, к которой подключён компьютер,
и выявляет потенциальные проблемы безопасности: слабое шифрование,
открытую сеть, устаревшие протоколы и т.д.

⚠️ Инструмент предназначен ТОЛЬКО для анализа собственной сети,
к которой у тебя есть легальный доступ и разрешение владельца.

Поддерживаемые ОС: Windows, Linux (macOS частично).

Использование:
    python wifi_security_auditor.py

Автор: [ilya0088]
Лицензия: MIT
"""

import platform
import re
import subprocess
import sys
from dataclasses import dataclass, field


@dataclass
class WifiInfo:
    ssid: str = "Неизвестно"
    encryption: str = "Неизвестно"
    authentication: str = "Неизвестно"
    signal: str = "Неизвестно"
    channel: str = "Неизвестно"
    raw: str = ""


@dataclass
class Finding:
    severity: str  # "critical", "warning", "info", "ok"
    message: str


SEVERITY_ICONS = {
    "critical": "🔴",
    "warning": "🟠",
    "info": "🔵",
    "ok": "🟢",
}


def run_command(cmd: list) -> str:
    """Выполняет команду и возвращает stdout, либо пустую строку при ошибке."""
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=15,
            encoding="utf-8", errors="ignore"
        )
        return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        print(f"[!] Не удалось выполнить команду {' '.join(cmd)}: {e}")
        return ""


def get_wifi_info_windows() -> WifiInfo:
    """Получает данные о текущем Wi-Fi через netsh (Windows)."""
    output = run_command(["netsh", "wlan", "show", "interfaces"])
    info = WifiInfo(raw=output)

    patterns = {
        "ssid": r"^\s*SSID\s*:\s*(.+)$",
        "authentication": r"^\s*Authentication\s*:\s*(.+)$",
        "encryption": r"^\s*Cipher\s*:\s*(.+)$",
        "signal": r"^\s*Signal\s*:\s*(.+)$",
        "channel": r"^\s*Channel\s*:\s*(.+)$",
    }
    for field_name, pattern in patterns.items():
        match = re.search(pattern, output, re.MULTILINE)
        if match:
            setattr(info, field_name, match.group(1).strip())
    return info


def get_wifi_info_linux() -> WifiInfo:
    """Получает данные о текущем Wi-Fi через nmcli (Linux)."""
    output = run_command([
        "nmcli", "-t", "-f",
        "active,ssid,signal,chan,security", "dev", "wifi"
    ])
    info = WifiInfo(raw=output)

    for line in output.splitlines():
        parts = line.split(":")
        if len(parts) >= 5 and parts[0] == "yes":
            info.ssid = parts[1] or "Скрыто"
            info.signal = f"{parts[2]}%"
            info.channel = parts[3]
            info.authentication = parts[4] or "Открытая (без пароля)"
            info.encryption = parts[4] or "Нет"
            break
    return info


def get_wifi_info() -> WifiInfo:
    system = platform.system()
    if system == "Windows":
        return get_wifi_info_windows()
    elif system == "Linux":
        return get_wifi_info_linux()
    else:
        print(f"[!] ОС {system} пока не поддерживается автоматически.")
        return WifiInfo()


def analyze(info: WifiInfo) -> list:
    """Анализирует полученные данные и формирует список находок."""
    findings = []
    auth = (info.authentication or "").upper()
    enc = (info.encryption or "").upper()

    # Проверка на открытую сеть
    if "OPEN" in auth or auth in ("", "NONE", "NEIZVESTNO"):
        findings.append(Finding(
            "critical",
            "Сеть открытая (без пароля) — весь трафик передаётся в незашифрованном виде. "
            "Любой в радиусе действия может перехватывать данные."
        ))

    # Проверка на устаревшие протоколы
    if "WEP" in auth or "WEP" in enc:
        findings.append(Finding(
            "critical",
            "Используется WEP — протокол взламывается за минуты специализированными "
            "утилитами. Немедленно смени на WPA2 или WPA3."
        ))
    elif "WPA" in auth and "WPA2" not in auth and "WPA3" not in auth:
        findings.append(Finding(
            "warning",
            "Используется WPA (первая версия) — устарел, есть известные уязвимости. "
            "Рекомендуется перейти на WPA2 или WPA3."
        ))
    elif "WPA3" in auth:
        findings.append(Finding(
            "ok",
            "Используется WPA3 — актуальный и наиболее защищённый стандарт на сегодня."
        ))
    elif "WPA2" in auth:
        findings.append(Finding(
            "ok",
            "Используется WPA2 — приемлемый уровень защиты, но если роутер "
            "поддерживает WPA3, стоит перейти на него."
        ))

    # Проверка шифрования
    if "TKIP" in enc:
        findings.append(Finding(
            "warning",
            "Используется шифрование TKIP — устарело и менее надёжно, чем AES/CCMP. "
            "Проверь настройки роутера и переключи на AES, если возможно."
        ))
    elif "AES" in enc or "CCMP" in enc:
        findings.append(Finding(
            "ok",
            "Используется шифрование AES/CCMP — надёжный современный алгоритм."
        ))

    # Сигнал
    signal_match = re.search(r"(\d+)", info.signal or "")
    if signal_match:
        signal_value = int(signal_match.group(1))
        if signal_value < 40:
            findings.append(Finding(
                "info",
                f"Слабый сигнал сети ({info.signal}) — это не проблема безопасности "
                "напрямую, но слабый сигнал может подталкивать к переподключению "
                "к менее защищённым или поддельным точкам доступа рядом."
            ))

    if not findings:
        findings.append(Finding(
            "info",
            "Не удалось однозначно определить параметры безопасности сети. "
            "Проверь настройки роутера вручную через его веб-интерфейс."
        ))

    return findings


def print_manual_checklist():
    """WPS и ряд других параметров нельзя надёжно проверить программно
    без специализированных инструментов — выводим чек-лист для ручной проверки."""
    print("\n📋 Дополнительно проверь вручную в настройках роутера:")
    checklist = [
        "WPS (Wi-Fi Protected Setup) — рекомендуется ОТКЛЮЧИТЬ. Уязвим к перебору PIN-кода.",
        "Пароль администратора роутера — должен быть изменён с заводского.",
        "Firmware роутера — обнови до последней версии (закрывает известные уязвимости).",
        "UPnP — если не используется, лучше отключить (снижает поверхность атаки).",
        "Гостевая сеть — используй отдельную сеть для гостей и IoT-устройств.",
        "Имя сети (SSID) — не должно содержать модель роутера или личные данные.",
    ]
    for item in checklist:
        print(f"  ☐ {item}")


def print_report(info: WifiInfo, findings: list):
    print("=" * 60)
    print("  WI-FI SECURITY AUDITOR — ОТЧЁТ")
    print("=" * 60)
    print(f"\n  SSID:            {info.ssid}")
    print(f"  Аутентификация:  {info.authentication}")
    print(f"  Шифрование:      {info.encryption}")
    print(f"  Сигнал:          {info.signal}")
    print(f"  Канал:           {info.channel}")

    print(f"\n{'-'*60}")
    print("  РЕЗУЛЬТАТЫ АНАЛИЗА")
    print(f"{'-'*60}\n")

    for finding in findings:
        icon = SEVERITY_ICONS.get(finding.severity, "•")
        print(f"  {icon} {finding.message}\n")

    critical_count = sum(1 for f in findings if f.severity == "critical")
    warning_count = sum(1 for f in findings if f.severity == "warning")

    print(f"{'-'*60}")
    print(f"  Итого: {critical_count} критичных, {warning_count} предупреждений")
    print(f"{'-'*60}")

    print_manual_checklist()


def main():
    print("[*] Определение текущей Wi-Fi сети...")
    info = get_wifi_info()

    if info.ssid == "Неизвестно" and not info.raw:
        print("[!] Не удалось получить данные о Wi-Fi сети.")
        print("[!] Убедись, что ты подключён к Wi-Fi и запускаешь скрипт с "
              "достаточными правами.")
        sys.exit(1)

    findings = analyze(info)
    print_report(info, findings)


if __name__ == "__main__":
    main()
