# NEXUS — где остановились и что делать дальше

Обновлено: 2026-12-06. Ветка: `main`. Подробная дорожная карта — [docs/ROADMAP.md](docs/ROADMAP.md).

## Коротко
Этапы **1–3 готовы**, этап **4 — 4a–4e готовы** (остался 4f — хранение ключей под DPAPI/TPM, нужен Windows). Этап 6 (чат и модерация, без интерфейса) готов. Этап 5 (серверная часть): готовы 5a (комнаты), 5b-1 (комнаты в протоколе, события, разделы/порядок/лимиты как в привычном списке каналов) и 5b-2 (Delivery Service MLS — [отчёт](docs/stage5/01-rooms-ds.md)); **5c — SFU готов** (пересылка голоса, «6 самых громких», тест «32 говорят»). Серверная часть голоса без Windows закончена; остались мелочи 5c (метрики SFU в `nexus-admin`, ICE-TCP), STUN для P2P — к этапу 8.
Голосового клиента и интерфейса пока нет: всё, что требует Windows (WASAPI, эхо- и шумоподавление, видео, Slint UI), ждёт доступа к Windows-машине.

## Что готово
| Этап | Что есть | Где | Отчёт |
|---|---|---|---|
| 1. Архитектура | Требования, архитектура, библиотеки, нагрузка, угрозы, риски, решения владельца | `docs/architecture/` | [00](docs/architecture/00-architecture.md), [08 — решения](docs/architecture/08-decisions.md) |
| 2a. Выбор SFU | Стенд, замеры str0m / webrtc-rs / mediasoup → **str0m** | `bench/sfu/` | [01](docs/stage2/01-sfu-benchmark.md) |
| 2b. Голосовой тракт (ядро) | Opus, адаптивный jitter buffer, VAD/PTT/mute, микшер, симулятор сети | `crates/nexus-audio/` | [02](docs/stage2/02-audio-pipeline.md) |
| 2c. E2EE комнаты | OpenMLS + SFrame, смена участников без обрывов голоса | `crates/nexus-crypto/src/room*.rs` | [03](docs/stage2/03-room-e2ee.md) |
| 2f. Гибрид P2P/SFU | NAT-матрица, STUN-ответчик, переключение путей без замирания | `bench/p2p/` | [04](docs/stage2/04-hybrid-p2p.md) |
| 3. Ядро сервера | SQLite (WAL, один писатель), регистрация через Telegram-бота, вход, сессии с ключом устройства, Device Lock, шлюз TLS 1.3 (PQ) + WebSocket, `nexus-admin`, systemd, метрики; проверено на Debian 12 (1 vCPU / 1 ГБ) | `crates/nexus-server/`, `crates/nexus-admin/`, `crates/nexus-proto/` | [stage3](docs/stage3/01-server-core.md) |
| 4a–4e. E2EE на клиенте | Фраза из 12 слов, ключи AIK/AAK/ARK, сертификаты устройств, архив истории, шифрование вложений, подключение нового устройства (HPKE + сверка кода, серверная часть и протокол), участники MLS проверяются по сертификатам | `crates/nexus-crypto/src/{identity,device,archive,link}.rs`, `crates/nexus-server/src/auth/linking.rs` | [stage4](docs/stage4/01-e2ee-keys.md) |

## Что делать дальше (по порядку)
### Без Windows (можно делать в облачной сессии)
1. **Этап 5 (серверная часть) — комнаты и SFU в `nexus-server`.** Это перенос логики из `bench/sfu/sfu-str0m` и `crates/nexus-crypto/src/room_sim.rs`:
   - ✅ комнаты, права, пароли, разделы, порядок, лимит участников, счётчик «в сети / всего» (`rooms.rs`, `hub.rs`, события `MemberJoined/MemberLeft/RoomDeleted/RoomsChanged`);
   - ✅ Delivery Service MLS (GroupInfo, порядок Commit-ов, удаление назначенным участником — сервер без OpenMLS, [08 §8](docs/architecture/08-decisions.md));
   - ✅ пересылка голоса str0m с пакетным циклом (`crates/nexus-sfu`), «N самых громких», серверный mute;
   - ✅ сценарий «32 говорят» как регрессионный тест (52 % ядра без ограничения, 15 % с «6 громкими»);
   - ⏳ метрики SFU в `nexus-admin status`, ICE-TCP; встроенный STUN-ответчик (подписанные запросы) — к этапу 8 (P2P).
2. ✅ **Этап 6 — чат комнаты (24 ч) и модерация** (сервер + шифрование клиента) — [отчёт](docs/stage6/01-chat-moderation.md). Владельца сервера назначить: `nexus-admin user role <имя> owner`.
3. ✅ **Этап 7 — друзья и ЛС** (сервер + шифрование клиента) — [отчёт](docs/stage7/01-friends-dm.md). Осталось на сервере: **хранилище вложений (blob) с квотами** — следующий шаг.
4. **Этап 10, часть — резервные копии** в приватный `Roskud/backup` (assets релиза, шифрование `age`, 3 последние копии) — схема в [08 §1](docs/architecture/08-decisions.md).

### Нужна Windows-машина
- Голос: захват и вывод WASAPI, WebRTC APM (AEC3, NS, AGC2), тест микрофона, PTT через Raw Input, режим «низкая задержка» (кадр 10 мс).
- **4f:** хранение ключей под DPAPI/TPM, SQLCipher.
- Видео: WGC, камера, аппаратные кодеры Media Foundation (NVIDIA/AMD/Intel), отображение в Slint.
- Интерфейс Slint (4 стиля, раскладки, режим экономии), установщик, подписанные обновления.

## Что нужно от владельца
- **Telegram-бот:** создать в @BotFather и положить токен на сервер в `/etc/nexus/secrets/telegram-bot.token` (права 0640, `root:nexus`). Без него сервер работает, но регистрация отключена.
- **Ключ подписи обновлений (Ed25519)** и **приватный ключ `age`** для резервных копий — хранить офлайн у себя, не в репозитории и не на сервере.
- **Fine-grained токен GitHub** только для `Roskud/backup` (Contents: read/write) — когда дойдём до резервных копий.
- **Доступ к Windows-машине** через Remote Control — для голосового клиента и интерфейса.

## Как собрать и проверить
```bash
cargo test --workspace                          # все тесты
cargo clippy --workspace --all-targets -- -D warnings
cargo run --release -p nexus-audio --example jbsim       # jitter buffer на моделях сети
cargo run --release -p nexus-crypto --example room_churn # E2EE комнаты при смене участников
```
- **Сервер для VPS собирается только в Debian 12** (иначе ошибка `GLIBC_2.38 not found`): CI-задача `server-debian12`. При публикации релиза архив `nexus-server-<тег>-debian12-x86_64.tar.gz` прикладывается автоматически.
- **Установка на сервер:** служебный пользователь `useradd --system --user-group --home-dir /var/lib/nexus --shell /usr/sbin/nologin nexus` → `nexus-admin init` (ключи, pepper, проверка портов) → `systemctl enable --now nexus-server` (unit в `deploy/systemd/`) → `nexus-admin user role <ваш логин> owner`. Пример конфига — `deploy/config/server.example.toml`. Секреты — в `/etc/nexus/secrets/` (права 0640, `root:nexus`): `telegram-bot.token`, `github-backup.token`.
- **Стенды:**
  - `bench/sfu` (замеры SFU, `./run.sh`), `bench/p2p` (NAT и переключение путей) — отдельные Cargo workspace.
  - Сборка mediasoup в окружении с ограниченной сетью требует обхода: зависимости из GitHub-релизов и `git clone` в `subprojects/` — см. [отчёт 2a](docs/stage2/01-sfu-benchmark.md).

## Известные ограничения и долги
- Голос и шифрование проверены на синтетике и симуляторах, а не на живой сети и реальной речи: проверка на слух — этап 5, полевой тест P2P — этап 8.
- Jitter buffer ускоряет и растягивает звук целыми кадрами на тихих местах, без WSOLA. Если будет слышно — добавить time-stretch.
- `nexus-server` пока не содержит сообщений (этапы 6–7). Значки статусов и ролей в списке комнат — забота интерфейса (Windows). Admin-команды для них появятся вместе с ними.
- Сверка кода безопасности собеседника (защита от подмены ключа аккаунта при первом контакте) — интерфейс на этапе 7.
- Состояние OpenMLS хранится в памяти (хранилище на SQLCipher — 4f).
