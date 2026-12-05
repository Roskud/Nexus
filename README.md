# NEXUS

Лёгкая собственная голосовая программа для небольшой игровой компании: дерево каналов, голос (Opus, WebRTC/UDP, SFU), чат канала, личные сообщения, демонстрация экрана и камера. Rust, клиент на Slint для Windows, сервер на Debian 12.

**Статус: этап 1 — архитектура.** Код в `crates/` — только каркас workspace, функциональность не реализована.

## Документы
- [Архитектура](docs/architecture/00-architecture.md)
- [Противоречия в требованиях и открытые вопросы](docs/architecture/01-requirements-issues.md)
- [Сравнение библиотек](docs/architecture/02-libraries.md)
- [Оценка нагрузки и бюджеты ресурсов](docs/architecture/03-capacity.md)
- [Безопасность, E2EE, модель угроз](docs/architecture/04-security.md)
- [Риски](docs/architecture/05-risks.md)
- [Журнал решений](docs/architecture/06-decisions.md)
- [Облегчённая редакция: что остаётся и что убрано](docs/architecture/07-scope-lite.md)
- [Дорожная карта](docs/ROADMAP.md)
