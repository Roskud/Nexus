//! Криптография NEXUS (docs/architecture/03-e2ee-identity.md).
//!
//! Всегда (и на сервере): фраза и ключи аккаунта (`identity`), сертификаты устройств и подписи
//! (`device`), архив и вложения (`archive`).
//! Только клиент (фича `client`): MLS-комнаты с SFrame (`room`, `room_sim`), подключение
//! нового устройства через HPKE (`link`).

pub mod archive;
pub mod device;
#[cfg(feature = "client")]
pub mod dm;
pub mod identity;
#[cfg(feature = "client")]
pub mod link;
#[cfg(feature = "client")]
pub mod room;
#[cfg(feature = "client")]
pub mod room_sim;
