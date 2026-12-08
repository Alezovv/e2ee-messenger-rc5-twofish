# CryptoMessenger (RC5 / Twofish, Diffie-Hellman, RabbitMQ)

Курсовой проект: десктопный мессенджер со сквозным шифрованием (E2EE) и минимизацией серверного хранения сообщений (Zero-Retention).

## Основные возможности

- **Собственная криптография (`CryptoCourseWork.Core`):**
  - блочный шифр **RC5-32/12/16** (64-битный блок, 12 раундов, ключ 128 бит, расширение ключа по RFC 2040);
  - блочный шифр **Twofish-128 / 192 / 256** (128-битный блок, 16 раундов, ключезависимые S-блоки, RS и MDS матрицы над `GF(2^8)`);
  - 7 режимов шифрования (**ECB, CBC, PCBC, CFB, OFB, CTR, RandomDelta**) с многопоточной обработкой блоков (`Parallel.For`) и поддержкой отмены;
  - 4 схемы дополнения (**Zeros** с передачей `OriginalLength`, **PKCS#7**, **ANSI X9.23**, **ISO 10126**);
  - протокол **Диффи-Хеллмана** на 2048-битной группе RFC 3526 Group 14 (выбор секрета `2 <= a <= q - 2`, проверка подгруппы `Y^q mod p == 1`) + модуль `PrimeUtilities` (тест Миллера-Рабина);
  - двухступенчатая выработка ключей по **HKDF-SHA256** (Extract + Expand; `encKey` + `macKey` с привязкой к `RoomId`) и канонический **HMAC-SHA256** (Encrypt-then-MAC).
- **Сервер (`CryptoCourseWork.Server`):**
  - **ASP.NET Core Minimal API** (.NET 10, HTTPS, JWT Bearer, RateLimiter);
  - учётные записи в SQLite (`COLLATE NOCASE`), хеширование паролей **PBKDF2-HMAC-SHA256** (600 000 итераций);
  - интеграция с брокером **RabbitMQ** (`RabbitMQ.Client 6.8`): публикация с Publisher Confirms (`ConfirmSelect`/`WaitForConfirmsOrDie`), временное хранение в `durable`-очередях до `POST /messages/ack` -> `BasicAck` (семантика `at-least-once`, удаление без долговременного архива), DLQ с TTL 60 с и резервная очередь в памяти при недоступности брокера;
  - привязка комнат по полному GUID `RoomId`, контроль криптополитики комнаты, одноразовый `DhSessionStore`, LAN SAN TLS-сертификат и UDP-обнаружение на порту `5052`.
- **Клиент (`CryptoCourseWork.Client`, Avalonia UI 12.1.6, MVVM):**
  - прикладное **AES-256-GCM**-шифрование чувствительных полей локальной БД SQLite (ключей сессий и текстов сообщений; мастер-ключ защищён через Windows DPAPI / файл `0600`);
  - TOFU TLS-пининг сертификатов в локальной сети (с обязательной проверкой отпечатка даже при `SslPolicyErrors.None`) и ручной выбор сервера после UDP-поиска;
  - 128-битный **Safety Number** для внеполосной сверки ключей, передача файлов фрагментами до 25 МБ через общий `ChunkTransferStore` и пакет отмены `TransferAbort`.

## Структура решения (`CryptoCourseWork.slnx`)

- `CryptoCourseWork.Core` - блочные шифры, режимы, набивка, Diffie-Hellman и `PrimeUtilities`.
- `CryptoCourseWork.Contracts` - общие DTO и перечисления для клиента и сервера.
- `CryptoCourseWork.Server` - REST API сервер (auth, контакты, комнаты, DH, poll/ack) и работа с RabbitMQ.
- `CryptoCourseWork.Client` - графический клиент на Avalonia UI (`ViewModels`, `Views`, `Crypto`, `Data`, `Network`).
- `CryptoCourseWork.Demo` - консольный стенд для проверки ядра и замеров скорости.
- `CryptoCourseWork.Tests` - 187 модульных и интеграционных тестов xUnit.

## Запуск и проверка

1. **Поднять RabbitMQ (Docker):**
   ```bash
   docker compose up -d
   ```
2. **Сборка и запуск тестов:**
   ```bash
   dotnet build CryptoCourseWork.slnx -c Release
   dotnet test CryptoCourseWork.slnx -c Release
   ```
3. **Запуск сервера и клиента (Windows, вызывают `scripts/*.ps1`):**
   - `run_messenger.bat` - поднимает RabbitMQ, сервер (`https://0.0.0.0:5051`) и 2 клиентских окна;
   - `run_server.bat` / `run_client.bat` - раздельный запуск;
   - `stop_messenger.bat` - остановка процессов.
