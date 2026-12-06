# NEXUS

Закрытое приложение голосовой связи и общения для небольшой игровой компании.
Голос (Opus, WebRTC/UDP, SFU), чаты голосовых комнат, друзья и личные сообщения, демонстрация экрана и веб-камера, сквозное шифрование (MLS + SFrame).
Клиент: Rust + Slint, Windows 10/11. Сервер: Rust, Debian 12 (Москва, 1 vCPU / ~955 МБ RAM, рядом с TeamSpeak).

**Статус: этап 3 (ядро сервера) готов.** Этап 2 выполнен без Windows-части (WASAPI, APM, видео — ждут доступа к Windows).
Код в `crates/` — только каркас workspace с границами модулей. Ни одна функция продукта ещё не реализована и не протестирована.

**Где остановились и что делать дальше — [STATUS.md](STATUS.md).**

## Документы этапа 1
| # | Документ | Содержание |
|---|---|---|
| 00 | [Архитектура](docs/architecture/00-architecture.md) | Общая схема, сервер, клиент, протоколы, хранение данных |
| 01 | [Анализ требований](docs/architecture/01-requirements-analysis.md) | Противоречия, неоднозначности, принятые трактовки, вопросы владельцу |
| 02 | [Сравнение библиотек](docs/architecture/02-libraries.md) | SFU (mediasoup / webrtc-rs / str0m), MLS, SFrame, аудио, видео, UI, план сравнительного теста |
| 03 | [E2EE, аккаунты, устройства, восстановление](docs/architecture/03-e2ee-identity.md) | Ключи, MLS-группы, SFrame, Device Lock, мнемофраза |
| 04 | [Оценка нагрузки](docs/architecture/04-capacity.md) | Трафик, pps, CPU, RAM, диск, бюджеты клиента |
| 05 | [Безопасность и модель угроз](docs/architecture/05-threat-model.md) | Нарушители, защиты, честные ограничения |
| 06 | [Риски](docs/architecture/06-risks.md) | Технические риски и меры |
| 07 | [Структура проекта](docs/architecture/07-project-structure.md) | Workspace, crates, зависимости, установка на сервер, CI |
| 2а | [Тест SFU](docs/stage2/01-sfu-benchmark.md) | str0m vs webrtc-rs vs mediasoup — выбран str0m |
| 2b | [Голосовой тракт](docs/stage2/02-audio-pipeline.md) | Opus, адаптивный jitter buffer, VAD/PTT, микшер, симулятор сети |
| 2c | [E2EE комнаты](docs/stage2/03-room-e2ee.md) | OpenMLS + SFrame, смена участников без обрывов голоса |
| 2f | [Гибрид P2P/SFU](docs/stage2/04-hybrid-p2p.md) | NAT-матрица, переключение путей без замирания |
| 3 | [Ядро сервера — ход работ](docs/stage3/01-server-core.md) | БД, аккаунты, Telegram-регистрация, сессии, Device Lock, шлюз TLS 1.3 (PQ), бот, nexus-admin, systemd, проверка на Debian 12 |
| 4 | [E2EE на клиенте — ход работ](docs/stage4/01-e2ee-keys.md) | Фраза, ключи, сертификаты устройств, архив, вложения |
| 08 | [Решения владельца](docs/architecture/08-decisions.md) | Копии в `Roskud/backup`, подтверждение регистрации через Telegram-бота |
| — | [Дорожная карта](docs/ROADMAP.md) | Этапы и критерии готовности |

## Сборка каркаса
```bash
cargo check --workspace
```
