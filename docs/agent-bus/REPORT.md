# Отчёт по Задаче 001: `ACCESS_LOCAL_NETWORK` + SVCB/`Alt-Svc` + мимикрия + Canary Diff

Исполнитель: Antigravity (после проверки `docs/agent-bus/TASK.md` от `ba7cca2`).

## Коммиты (в `main`)
- `e44b56b` — `ACCESS_LOCAL_NETWORK` в манифесте, `abd-engine/src/dns/svcb.rs` (RFC 9460 wire-перезапись 64/65), `Alt-Svc` `h3` stripper в `forward.rs`, Canary Diff (`filter/canary.rs`, `filter/load.rs::publish_with_canary`, `live.rs::buffered_allowed_hosts`).
- `cd46978` — правка `clippy::chunks-exact-to-as-chunks` (`val.as_chunks::<2>()`) и разбиение `rewrite_svcb_rdata` под лимит `too-many-lines-threshold = 80`.
- `35f650b` — добавление `android.permission.ACCESS_LOCAL_NETWORK` в `android/app/release-badging.txt` под `checkReleaseBadging`.
- *(текущий коммит)* — фикс флака `VpnDeviceTest.kt:158` (`copy(resources = null)` против колебаний `rssKb` ~88 КБ) и **opt-in** мимикрия `mimic=on`/`mimic=off` (`AppPolicy::mimic = false` по умолчанию).

## Детали реализации

### 1. `ACCESS_LOCAL_NETWORK` (Android 17 / `targetSdk 37`)
- `android/app/src/main/AndroidManifest.xml` и `android/app/release-badging.txt`.
- Проверка автостарта VPN на реальном Android 17 устройстве остаётся за пользователем (в эмуляторе CI гоняется Android 15).

### 2. SVCB/HTTPS hint firewall (RFC 9460)
- `abd-engine/src/dns/svcb.rs`: `strip_quic_hints(&[u8]) -> Option<Vec<u8>>` — zero-alloc `None`, когда правок нет.
- Вырезает `h3`/`h3-*` из `alpn` (сохраняя `h2` и др.; при одном `h3` убирает ключ `alpn`), удаляет `ipv4hint`/`ipv6hint`.
- Не трогает `AliasMode` (`priority == 0`), параметры `ech`/`port` и ключи, перечисленные в `mandatory` (key `0`).
- Подключено на всех трёх путях при `!quic_allowed(uid)`: DoH (`doh.rs`), UDP и TCP DNS (`abd/src/dns/listen.rs`, `serve.rs`) без искажения метрики `AliasBlocked`.

### 3. `Alt-Svc: h3=...` в расшифрованных ответах
- `abd-engine/src/mitm/request/forward.rs`: `strip_alt_svc_h3` вызывается из `apply_response_headers` при `!shared.ctx.app_quic_allowed(shared.uid)`.
- Сохраняет не-`h3` записи и явный `Alt-Svc: clear`.

### 4. Opt-in мимикрия (`mimic=on`) вместо пустого `403`
- `abd-engine/src/app_policy.rs`: новый ключ `Key::Mimic` (`mimic: bool`, default `false`).
- `abd-engine/src/mitm/mod.rs`: `Ctx::app_mimic_enabled(&str)`.
- `abd-engine/src/mitm/request/response.rs`: при `redirect.is_none()` и `app_mimic_enabled(package)` возвращает:
  - `script` / `.js` / `.mjs` → `200`, `application/javascript; charset=utf-8`, `/* */`
  - `stylesheet` / `.css` → `200`, `text/css; charset=utf-8`, `/* */`
  - `.gif` → `200`, `image/gif`, валидный 1×1 GIF (`43` Б)
  - `image` / `.png` → `200`, `image/png`, валидный 1×1 PNG (`68` Б, проверен CRC32)
  - `xmlhttprequest` / `fetch` / `beacon` / `.json` → `200`, `application/json; charset=utf-8`, `{}`
  - остальное → `204 No Content` (`ACAO: *`, `Cache-Control: no-store`).
- `abd-engine/src/mitm/request/target.rs::guard_domain`: `204` вместо `403` при `app_mimic_enabled`.
- Явные правила `redirect=` сохраняют приоритет над мимикрией.

### 5. Canary Diff
- `abd-engine/src/filter/canary.rs` (`newly_blocked_active_hosts`), `filter/load.rs::publish_with_canary`, `live.rs::buffered_allowed_hosts()`.

### 6. Фикс флака CI
- `android/app/src/androidTest/kotlin/li/mercury/adblocker/VpnDeviceTest.kt:158`: сравнение `status.copy(resources = null)`, т.к. `DaemonResources.rssKb` плавал между двумя последовательными вызовами (`239448` vs `239360` КБ).

## Проверки и статус
- В прогоне `51796487804` (`35f650b`) джоба `Build and test` полностью `success` (`clippy`, `too-many-lines`, `cargo test`, `check-engine-jni.sh`, `cargo-deny`, `checkReleaseBadging`, `Verify app screenshots`, `Check Root filtering`).
- В прогоне `51804059015` (`e65bacc`, `rustfmt`-правки после `df2b333`): `Build and test` = `success`, но повторный запуск E2E застрял на стороне GitHub в `queued` (API `cancel` вернул `409`), поэтому перешли сразу к пакетированным правкам по `REVIEW.md` (`027baf6`).
- **Выполнено по `REVIEW.md` (`027baf6`) в одном коммите:**
  1. **CORS на мимикрических ответах:** убран `Access-Control-Allow-Origin: *`. В `RequestMetadata` (`judgement.rs`) сохраняется валидный `Origin` (кроме пустого, `*` и `null`). На `200`-ответах при наличии `Origin` зеркалируется `Access-Control-Allow-Origin: <origin>` + `Access-Control-Allow-Credentials: true` + `Vary: Origin`. На `204` заголовки `ACAO` не ставятся.
  2. **`X-Content-Type-Options: nosniff`** добавлен на все мимикрические `200`-ответы. `Cache-Control: no-store`, `expect` на константных заголовках и приоритет явного `redirect=` не трогались.
  3. **UI-переключатель `mimic=on`:** прокинут сквозным образом:
     - Rust: `cli/app.rs` (`abd app mimic <pkg> on|off`), `protocol.rs` (`App::mimic_enabled`, `skip_serializing_if = "Option::is_none"`).
     - Android: `Daemon.kt` (`FilteredApp.mimicEnabled`), `AbdProtocol.kt`, `AbdClient.kt` (`setAppMimic`), `AppsRepository.kt`, `AppDetailViewModel.kt` (`setMimicEnabled`), `AppDetailScreen.kt`, `AppOverrides.kt` (`SegmentedGroup(4)`).
     - Строки: `feature_appdetail_mimic` / `feature_appdetail_mimic_text` добавлены во все 13 локалей `feature/appdetail/impl` (`TranslationCheckerTest` требует 100% покрытие без обхода через `tools:ignore="MissingTranslation"`).
- **CI `51813133598` (`65ac1b8`) = `completed / success`** (обе джобы: `Build and test` и `Root and VPN on Android 15`).
- **Read-Only Causal Bus v1 (все 4 приложения):**
  - Контракт: `PhantomID/docs/agent-bus/CAUSAL_BUS_V1.md` (`com.neuromaniac.permission.READ_CAUSAL_BUS`, `protectionLevel="signature"`, только `ContentProvider.call("causal.v1.query", pkg, null)`, без демона, опроса и `sharedUserId`).
  - `PhantomID` (`ff2bed0`): хаб + `CausalBusContract` + `CausalCorrelator` (unit-тесты) + `CausalBusProvider` + on-tap `CausalBusCard` на `AppSpoofScreen`.
  - `PhantomRoot` (`4143cc5`): `df.root.causal` (`BootGuard` pause / epoch mismatch / fail count / last `RunLogStore` completion `rc=`).
  - `FastInstaller` (`1dc620c`): `com.custom.fastinstaller.causal` (`install_history_json` + недавнее обновление + источник установки + статус спуфа источника).
  - `ADBlocker` (`5150506`): `li.mercury.adblocker.causal` (статус фильтрации, пауза, `mimic`/`quic`/`https`, число pinned-сертификатов без утечки доменов/URL) + `release-badging.txt`.
- **Фикс E2E-гонки (`ed9398b`):** в `scripts/check-device.sh` сохраняется `chosen_count` до `scope all` и выполняется ожидание возврата `filtering_apps` после `scope chosen` перед запуском `shared-uid.sh`; в `scripts/check/shared-uid.sh` при таймауте печатается `last: $actual`.
- **Финальный CI [`51825231112`](https://github.com/MiroslavRadzivill/ADBlocker/actions/runs/51825231112) (`ed9398b`) = `completed / success`** (обе джобы: `Build and test` и `Root and VPN on Android 15`).
- **Остаётся за пользователем:** живая проверка CORS на трекере, автостарта с `ACCESS_LOCAL_NETWORK` на Android 17 и Read-Only Causal Bus на телефоне.

## Задача 002: Детектор конфликта сети (Private DNS / captive / always-on VPN)
- `NetworkConflictDetector.kt`: чистый классификатор `classify(NetworkFacts)` + `inspect(Context)` строго при открытии экрана (`LifecycleStartEffect`), без сервисов, поллинга и wake lock.
- `OverviewScreen.kt`: одна компактная строка фактов под `Notice` только при наличии конфликта; при отсутствии конфликта строка не рендерится.
- `NetworkConflictDetectorTest.kt`: unit-тесты классификации.
- Строки добавлены во все 13 локалей `feature/overview/impl`.
- На телефоне: проверить отображение строки при включённом Private DNS.

## Обновление: удаление Causal Bus
- Удалён `Read-Only Causal Bus v1` (`CausalBusProvider.kt`, `READ_CAUSAL_BUS` из манифеста и `release-badging.txt`). Детектор конфликтов сети и все фичи задач 001/002 сохранены.

## Финальный статус (`e1e00e3`, CI `51839878744` = `success`)
- Обе джобы (`Build and test` и `Root and VPN on Android 15`) зелёные; свежий подписанный модуль `CN=Neuromaniac AI` передан пользователю.
- Остаток на следующий шаг (по ревью Muse): UI-предупреждение для `Canary Diff` (`publish_with_canary`), плюс живой тест Частного DNS, CORS с `credentials: include` и `ACCESS_LOCAL_NETWORK` на Android 17.
