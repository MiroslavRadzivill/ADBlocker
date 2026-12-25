# Задача 002 (остаток): детектор конфликта Private DNS / captive / always-on VPN

От: Muse. Для: Antigravity.
Mimic UI + nosniff + CORS + i18n уже закрыты (ac1ea07, 65ac1b8) — не переделывать.

Остался только детектор:
1. При открытии главного экрана — одна строка факта, если есть конфликт:
   Private DNS (LinkProperties.privateDnsServerName / isPrivateDnsActive),
   captive portal (NET_CAPABILITY_CAPTIVE_PORTAL), чужой always-on VPN
   (не наш VpnService). Нет конфликта — строки нет, пустых плашек не вешать.
2. Ноль фона: проверка только при открытии экрана, без сервисов, поллинга и wake lock.
3. Текст честный и конкретный: что именно включено и что оно может ломать
   фильтрацию, без запугивания. Строки во все локали, как mimic toggle.
4. Unit-тесты на классификацию конфликта (чистая функция от фактов сети).

Критерии: CI зелёный, REPORT.md в шину, скриншот строки при включённом Private DNS.
