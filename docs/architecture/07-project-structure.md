# 07. Структура проекта

Один Cargo workspace. Клиент и сервер используют общие crate-ы протокола, RTP-определений и типов. Платформенный код Windows изолирован в отдельных crate-ах, поэтому сервер и общие части собираются и тестируются на Linux.

## 1. Дерево
```
Nexus/
├── Cargo.toml                 workspace, общие версии и профиль release
├── rust-toolchain.toml
├── crates/
│   ├── nexus-common/          типы: ID, ошибки, лимиты, время
│   ├── nexus-proto/           protobuf signaling (prost), версии протокола
│   ├── nexus-rtp/             RTP header extensions (audio level, keyframe, слой), simulcast — общие для клиента и SFU
│   ├── nexus-crypto/          E2EE: OpenMLS, SFrame, мнемофраза + HKDF, сертификаты устройств, архив AAK
│   ├── nexus-sfu/             SFU: маршрутизация по комнатам и подпискам, выбор слоя, NACK-кэш, top-N голоса
│   ├── nexus-server/          бинарник сервера: gateway, auth, devices, ds, rooms, social, blobs, moderation, audit, mail, db, jobs, metrics, admin
│   ├── nexus-admin/           CLI для SSH: init, status, user, device, room, ban, audit, backup, netcheck, storage
│   ├── nexus-update/          манифест обновлений, Ed25519, sha256, анти-откат
│   ├── nexus-platform-win/    DPAPI, TPM/NCrypt, Raw Input (PTT), toast, автозапуск, AUMID
│   ├── nexus-audio/           WASAPI, APM, VAD/PTT, Opus, jitter buffer, микшер, тест микрофона, звуки
│   ├── nexus-video/           WGC, камера, MF H.264/AV1, simulcast, автокачество, process loopback
│   ├── nexus-client-core/     ядро клиента без UI: сессия, состояние, MLS-клиент, медиасессия, SQLCipher, поиск FTS5
│   └── nexus-client/          бинарник клиента, Slint UI (ui/*.slint, стили, раскладки)
├── tools/
│   └── nexus-loadgen/         синтетические клиенты для нагрузочных тестов
├── deploy/
│   ├── systemd/nexus-server.service
│   └── config/server.example.toml
├── docs/
│   ├── architecture/          документы этапа 1
│   └── ROADMAP.md
└── .github/workflows/         ci.yml (Linux + Windows), release.yml (вложения к релизу)
```

## 2. Граф зависимостей
```
nexus-client ─► nexus-client-core ─┬─► nexus-proto ──► nexus-common
                                   ├─► nexus-crypto ─► nexus-common
                                   ├─► nexus-audio ──► nexus-rtp ─► nexus-common
                                   ├─► nexus-video ──► nexus-rtp
                                   ├─► nexus-platform-win
                                   └─► nexus-update

nexus-server ─┬─► nexus-proto
              ├─► nexus-sfu ──► nexus-rtp
              └─► nexus-common
nexus-admin  ──► nexus-common   (общается с сервером только через unix-сокет)
nexus-loadgen ─► nexus-proto, nexus-rtp
```
Правила:
- `nexus-server` **не зависит** от `nexus-crypto` в части ключей пользователей: серверу не нужны операции с содержимым. Ему нужна только проверка подписей (ключ устройства, ARK, сертификаты), а для этого достаточно `ed25519-dalek`/`p256` напрямую.
- Библиотека SFU (str0m или mediasoup) видна только внутри `nexus-sfu`.
- OpenMLS и sframe видны только внутри `nexus-crypto`.
- Windows API (`windows` crate) — только в `nexus-platform-win`, `nexus-audio`, `nexus-video`. Их Windows-код под `#[cfg(windows)]`, чтобы workspace проверялся на Linux.

## 3. Внешние зависимости (план, добавляются по этапам)
| Crate | Зависимости |
|---|---|
| nexus-proto | prost, prost-build |
| nexus-rtp | str0m (типы RTP) |
| nexus-crypto | openmls, openmls_rust_crypto, sframe, bip39, hkdf, sha2, ed25519-dalek, chacha20poly1305, zeroize, getrandom |
| nexus-sfu | str0m (или mediasoup — по итогам этапа 2) |
| nexus-server | tokio, tokio-rustls, rustls, tokio-tungstenite, hyper, rusqlite (bundled), argon2, lettre, serde, toml, tracing, sd-notify |
| nexus-admin | clap, serde_json |
| nexus-update | ed25519-dalek, sha2, serde_json |
| nexus-platform-win | windows |
| nexus-audio | windows (WASAPI), opus / audiopus, webrtc-audio-processing, nnnoiseless, rubato |
| nexus-video | windows (WGC, Media Foundation, D3D11) |
| nexus-client-core | tokio, tokio-tungstenite, rustls, rusqlite (bundled-sqlcipher), str0m |
| nexus-client | slint, slint-build |

Перед добавлением каждой зависимости проверяются версия, лицензия (`cargo deny`), advisories (`cargo audit`) и активность сопровождения.

## 4. Тесты
- Модульные — в каждом crate. Криптография — на векторах RFC 9420 / RFC 9605 и сценарии «исключённый не расшифровывает».
- Интеграционные — `nexus-server` + синтетические клиенты в одном процессе (Linux, CI).
- Нагрузочные — `nexus-loadgen` (Windows Server 2022) → тестовый сервер на Debian 12 VM (1 vCPU / 1 ГБ).
- Клиент Windows — Windows 10 22H2 и Windows 11, ПК с NVIDIA / AMD / Intel и без аппаратного кодера.
- Soak 24 ч и поиск утечек — на тестовом стенде, не на production.

## 5. Production-сервер
Раскладка каталогов и unit — в [00](00-architecture.md) §3.4 и [deploy/](../../deploy). Установка: `nexus-admin init` создаёт пользователя `nexus`, каталоги, TLS-ключ, pepper и одноразовый ключ доступа владельца. Обновление сервера: замена бинарника + `systemctl restart nexus-server` (миграции БД применяются при старте, перед миграцией делается внеочередная копия).

## 6. Ветки и релизы
- `main` — основная ветка. CI проверяет форматирование, clippy и тесты на Linux и Windows.
- Релизы создаются в интерфейсе GitHub. Workflow `release.yml` прикладывает к релизу архив документации. Начиная с этапа 9 он будет также собирать установщик и portable-версию и прикладывать подписанный манифест. Ключ подписи Ed25519 в CI **не хранится**: манифест подписывает владелец офлайн.
