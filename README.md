# HorseTorrent (`gayhorsestorrent`)

Минималистичный BitTorrent-клиент с TUI на Rust. Главный приоритет — **минимум внешних зависимостей** и понятная архитектура на стандартной библиотеке: bencode, SHA-1, HTTP/1.1, UDP-трекеры, DHT, PEX, MSE/PE, TOML-конфиг и темы, лимиты скорости, файловый пикер и killswitch написаны вручную.

## Зависимости

В `Cargo.toml` только четыре прямых крейта:

- `ratatui` и `crossterm` — TUI и ввод;
- `rustls` (криптопровайдер `ring`, без OpenSSL) и `webpki-roots` — HTTPS-трекеры.

Всё остальное реализовано на `std`:

- bencode-декодер с сохранением точных байтовых границ `info` для `info_hash`;
- SHA-1 (FIPS 180-4) для `info_hash` и проверки каждого куска;
- HTTP/1.1-клиент (`Content-Length`, `chunked`, `Connection: close`) и HTTPS поверх `rustls`;
- UDP-трекеры (BEP 15: `connect`/`announce`, компактные IPv4/IPv6-списки пиров);
- mainline DHT (BEP 5: `ping`, `find_node`, `get_peers`, `announce_peer`);
- PEX (BEP 10 extended handshake + BEP 12 `ut_pex`);
- MSE/PE-шифрование (DH-768, RC4-drop1024, SHA-1) без внешних крипто-крейтов;
- сеть на `std::net`, потоки `std::thread`, каналы `std::sync::mpsc` (без tokio);
- собственный минимальный TOML-парсер/сериализатор для конфига и тем;
- разбор CLI-аргументов, файловый пикер, хранилище кусков и killswitch.

## Сборка и запуск

Нужен Rust **1.88+**.

```bash
cargo build --release
./target/release/horsetorrent --help
./target/release/horsetorrent --version

# запустить TUI; список торрентов восстановится из сохранённых копий
./target/release/horsetorrent

# скачать конкретные .torrent в каталог из настроек
./target/release/horsetorrent path/to/file.torrent

# свой каталог загрузки, свой конфиг и несколько торрентов
./target/release/horsetorrent --dir ~/Downloads one.torrent two.torrent
./target/release/horsetorrent -d /data/torrents -- weird-name.torrent
./target/release/horsetorrent --config ./my.toml
```

Опции CLI:

| Опция | Значение |
|---|---|
| `-d, --dir <DIR>`, `--dir=<DIR>` | каталог загрузки на этот запуск (переопределяет `download_dir`; сохранится в конфиг при следующем сохранении настроек) |
| `-c, --config <FILE>`, `--config=<FILE>` | файл конфигурации TOML (переопределяет путь XDG; кастомные темы ищутся в `<каталог файла>/themes/`) |
| `-V, --version` | показать версию |
| `-h, --help` | справка |
| `--` | все следующие аргументы считать путями к `.torrent` |

Ошибки чтения/парсинга конфига выводятся в stderr и завершают запуск с кодом 1; отсутствующий файл конфига означает настройки по умолчанию.

## Возможности

- **`.torrent` (BEP 3):** `announce` + `announce-list`, `info.name`, `piece length`, `pieces`, `length` и `files`; `info_hash` = SHA-1 ровно по исходным байтам словаря `info`.
- **Трекеры:** HTTP (BEP 3), HTTPS (TLS через `rustls` + `webpki-roots`), UDP (BEP 15). Анонсы `started`, `completed`, `stopped` и периодические; в запросе передаются `uploaded`, `downloaded`, `left`, `port`, `compact=1`, `numwant`. Разбираются компактные `peers`/`peers6`, словари пиров, `interval`, `complete`, `incomplete`, `failure reason`.
- **Шифрование MSE/PE:** режимы `disable` (только plaintext), `prefer` (MSE с откатом на plaintext) и `require` (только MSE/RC4). Входящий listener определяет протокол по первому байту (handshake `0x13` = plaintext, иначе MSE).
- **Сидирование:** один общий TCP-listener на приложение; после завершения загрузки worker продолжает отдавать проверенные куски по `REQUEST` (до 16 KiB на блок) и анонсирует `completed`/`stopped`. Входящие соединения маршрутизируются по `info_hash` из handshake или MSE. Работает для single-file и multi-file торрентов.
- **DHT (BEP 5):** собственный UDP-узел, bootstrap-адреса по умолчанию (`router.bittorrent.com:6881`, `dht.transmissionbt.com:6881`, `router.utorrent.com:6881`), периодические lookup'ы для активных торрентов и выдача найденных пиров в общий peer book. Порт DHT совпадает с портом прослушивания (при занятости берётся свободный UDP-порт).
- **PEX (BEP 10/12):** extended handshake с `ut_pex`, отправка и приём `added`/`added.f`/`added6` в обе стороны — исходящие сессии и входящий сервер.
- **Лимиты скорости:** глобальные лимиты загрузки и отдачи в КиБ/с (0 = без лимита); применяются на лету к активным worker'ам и входящим сессиям через pacer.
- **Проверка и докачка:** SHA-1 каждого куска до записи; готовые куски при старте проверяются на диске и пропускаются; повреждённый кусок отбрасывается, пир отключается. Кусок может пересекать границы файлов multi-file торрента.
- **Защита путей:** компоненты с `/`, `\`, `..`, `.`, NUL и управляющими символами отклоняются; управляющие символы вычищаются из текстов, попадающих в TUI.
- **Несколько торрентов одновременно:** на каждый торрент — отдельный worker-поток; UI обновляется событиями через `mpsc`.
- **Сохранение списка:** копия каждого добавленного `.torrent` атомарно сохраняется в XDG data-каталог и восстанавливается при следующем запуске. Удаление торрента из списка (`d`/`Delete`) убирает и сохранённую копию, файлы на диске остаются.
- **Настройки и темы:** экран настроек `s` с немедленным применением и сохранением в `config.toml`; две встроенные темы и кастомные TOML-темы.

## Killswitch

Killswitch — сквозная блокировка сети, а не только индикатор в UI:

1. `Killswitch::activate()` выставляет `AtomicBool` и немедленно закрывает (`shutdown(Both)`) все зарегистрированные TCP-сокеты; зарегистрированные UDP-сокеты переводятся в nonblocking, а их циклы (DHT, UDP-трекеры) проверяют флаг и прекращают обмен.
2. `Killswitch::connect()` — единственная точка исходящих TCP-соединений (трекеры и пиры). Пока флаг активен, она сразу возвращает ошибку; гонка «соединение устанавливалось в момент активации» закрыта повторной проверкой после регистрации.
3. Входящий TCP-listener не принимает соединения при активном killswitch; уже принятые сокеты зарегистрированы и закрываются активацией.
4. Все циклы чтения/записи (HTTP/HTTPS/UDP-трекеры, handshake и обмен с пиром, отдача блоков) проверяют флаг, используют короткие таймауты и прерываются при `shutdown`.
5. Worker торрента переходит в `Пауза (K)` и не делает анонсов/реконнектов, пока killswitch активен; сидирование на паузе.
6. Уже проверенные SHA-1 куски остаются на диске; незавершённый кусок в памяти отбрасывается.
7. Снятие — только явное: `U`. Worker сразу возобновляет анонс и загрузку с проверенных кусков.

При активном killswitch вверху появляется красный баннер `KILLSWITCH ACTIVE`, в строке состояния — `KILLSWITCH: ON`; события активации/снятия пишутся в журнал. При выходе `App::shutdown()` останавливает worker'ы, DHT и listener и активирует killswitch, чтобы закрыть все сокеты.

Ограничение: DNS-разрешение и уже начавшийся `connect_timeout` (не более 4 с) нельзя прервать средствами `std`; данные по такому соединению всё равно не передаются, а сокет закрывается сразу при регистрации.

## Горячие клавиши

| Клавиша | Действие |
|---|---|
| `a` или `o` | ввести путь к `.torrent` вручную (относительный, абсолютный, `~/…`, можно в кавычках) |
| `f` | встроенный файловый пикер: каталоги и файлы `*.torrent` |
| `s` | экран настроек (тема, порт, шифрование, DHT, PEX, UDP-трекеры, лимиты, каталог) |
| `t` | переключить тему (встроенные и кастомные по кругу) |
| `d`, `D` или `Delete` | убрать выбранный торрент из списка (сохранённая копия `.torrent` удаляется, скачанные файлы остаются) |
| `K` | **включить killswitch** (мгновенно разорвать все соединения и заблокировать сеть) |
| `Ctrl+X` | то же самое, работает в любом режиме, включая ввод пути, пикер и настройки |
| `U` | явно снять killswitch и возобновить работу |
| `↑` / `↓`, `k` / `j` | выбрать торрент в таблице |
| `q` / `Q` | выход (в обычном режиме); `Ctrl+C` — выход из любого режима |
| `Enter` | ввод пути: добавить торрент; пикер: войти в каталог / выбрать `.torrent` |
| `Backspace` | в пикере: подняться на каталог вверх (также работает строка `..`) |
| `Esc` | отменить ввод пути / закрыть пикер / закрыть настройки |
| `Ctrl+U` | очистить строку ввода пути или редактируемое значение настройки |

В файловом пикере: `↑`/`↓` или `j`/`k`, `Enter` — войти в каталог или выбрать `.torrent`, `Backspace` — наверх, `Esc` — закрыть.

На экране настроек: `↑`/`↓` или `j`/`k` — выбор строки, `Enter`/`→`/`l` — редактировать или переключить, `←`/`h` — назад/предыдущее значение, `s` — сохранить, `Esc`/`q` — закрыть. Изменения применяются сразу и сохраняются в `config.toml`; при вводе текста `Enter` применяет, `Esc` отменяет, `Backspace` и `Ctrl+U` редактируют строку.

## Настройки и конфигурация

Пути по умолчанию (XDG):

- конфиг: `$XDG_CONFIG_HOME/horsetorrent/config.toml`, иначе `~/.config/horsetorrent/config.toml`;
- кастомные темы: `$XDG_CONFIG_HOME/horsetorrent/themes/*.toml` (или `~/.config/...`);
- сохранённые копии торрентов: `$XDG_DATA_HOME/horsetorrent/torrents/<info_hash_hex>.torrent`, иначе `~/.local/share/horsetorrent/torrents/`.

`--config <FILE>` заменяет файл конфига; каталог тем при этом — `<родительский каталог FILE>/themes/`. XDG data-каталог для копий `.torrent` не меняется.

Пример `config.toml` (значения по умолчанию):

```toml
# HorseTorrent configuration (TOML)
[general]
download_dir = "downloads"

[ui]
theme = "caucasus-dark"

[network]
listen_port = 6881          # 0 — автоматически выбрать свободный порт
encryption = "prefer"       # disable | prefer | require
enable_dht = true
enable_pex = true
enable_udp_trackers = true
dht_bootstrap = ["router.bittorrent.com:6881", "dht.transmissionbt.com:6881", "router.utorrent.com:6881"]

[limits]
download_kib = 0            # КиБ/с, 0 — без лимита (максимум 16*1024*1024)
upload_kib = 0
```

- `listen_port`: `0..=65535`; `0` — эфемерный порт, фактический порт публикуется worker'ам и трекерам. При смене порта в настройках новый listener сначала биндится, затем останавливается старый; при ошибке старый listener и прежний порт в настройках сохраняются. DHT перезапускается на новом порту только при успешной смене.
- `encryption`: `disable` / `prefer` / `require` (алиасы `off`, `none`, `auto`, `on` и т. п. принимаются при чтении).
- `dht_bootstrap`: до 16 адресов `host:port`; пустой или невалидный список заменяется значениями по умолчанию.
- Неизвестные ключи TOML игнорируются; некорректные значения дают ошибку с указанием ключа. Запись атомарная (временный файл + rename).
- Лимиты, режим шифрования, DHT/PEX/UDP-трекеры и тема применяются к уже запущенным торрентам без перезапуска.

## Темы

Встроенные темы (основные):

- `caucasus-dark` (по умолчанию) — тёмная палитра CaucasusSlopes;
- `caucasus-light` — светлая палитра CaucasusSlopes.

Кастомная тема — файл `<каталог тем>/<имя>.toml`; имя темы = имя файла без `.toml` (имена встроенных тем зарезервированы). Роли задаются цветами `#RRGGBB`, отсутствующие роли наследуются от `caucasus-dark`:

```toml
# themes/moss.toml
bg = "#102030"
text = "#f0f0f0"
selection_bg = "#3a5f3a"
selection_text = "#ffffff"
link = "#66aaff"
ok = "#00ff00"
warning = "#ffcc00"
error = "#ff3333"
accent = "#123456"

[colors]
# альтернативная форма записи: key = "#RRGGBB" или [theme] key = "#RRGGBB"
```

Поддерживаемые роли: `bg` (`background`), `text` (`foreground`), `list_bg`, `list_text`, `alt_row`, `button_bg`, `button_text`, `selection_bg`, `selection_text`, `link`, `visited`, `active_title`, `active_title_text`, `inactive_title`, `inactive_title_text`, `frame` (`border`), `ok` (`success`), `warning` (`warn`), `error` (`err`), `muted`, `faint`, `accent` (`teal`, `cyan`). Неизвестные роли игнорируются, битые значения цвета отклоняют тему с сообщением в журнале. Тема выбирается по `ui.theme`; если тема не найдена, используется `caucasus-dark`. `t` и настройки переключают тему по кругу: сначала встроенные, затем кастомные в алфавитном порядке.

## Ограничения

- На один торрент одновременно работает одна **исходящая** peer-сессия (последовательный перебор пиров из tracker/DHT/PEX peer book); торренты качаются параллельно. Входящие соединения сидирования обслуживаются отдельными потоками.
- Нет magnet-ссылок, µTP, webseed (BEP 19), выборочного скачивания файлов, прокси и UPnP/NAT-PMP.
- DHT — минимальный mainline-узел: таблица узлов и пиров хранится в памяти и не сохраняется между запусками; bootstrap-адреса разрешаются при старте.
- MSE/PE — совместимое шифрование RC4 (DH-768), а не VPN и не аутентификация пира по сертификату.
- HTTPS-трекеры доверяют только корням `webpki-roots`; произвольный системный/приватный CA не настраивается.
- Лимиты скорости глобальные (общие для всех торрентов), не per-torrent.
- Состояние загрузки восстанавливается проверкой файлов на диске (при старте проверяются SHA-1 кусков); недокачанные куски скачиваются заново.
- Приложение не демонизируется; TUI завершается по `q`/`Ctrl+C`.

## Архитектура

```
src/
├── main.rs        разбор CLI, ratatui::try_init/restore, цикл событий TUI
├── lib.rs         публичные модули библиотеки (удобно для тестов и embedders)
├── model.rs       TorrentStatus, StatsUpdate, AppEvent — данные worker → UI
├── app.rs         App, TorrentRow, InputMode, FilePicker, настройки, темы, персистентность
├── ui.rs          отрисовка ratatui на Theme: таблица, детали, журнал, настройки, попапы
├── worker.rs      поток на торрент: resume, анонсы, пиры, сидирование, пауза killswitch
├── shared.rs      NetRuntime, Registry, TorrentShared, peer book, счётчики
├── server.rs      общий TCP-listener: plaintext/MSE accept, отдача блоков, PEX
├── peer.rs        протокол BitTorrent: handshake, сообщения, конвейер, upload, PEX
├── mse.rs         MSE/PE: DH-768, RC4-drop1024, PeerStream, handshake initiator/responder
├── pex.rs         BEP 10 extended handshake и BEP 12 ut_pex
├── tracker.rs     HTTP/HTTPS (rustls) и UDP (BEP 15) трекеры, разбор ответов
├── dht.rs         mainline DHT (BEP 5) на UDP: lookup'ы, пиры, KRPC-ответы
├── rate.rs        глобальные лимиты и pacer'ы загрузки/отдачи
├── killswitch.rs  AtomicBool + реестр TCP/UDP сокетов + connect()/register()
├── settings.rs    Settings (TOML), EncryptionMode, XDG-пути AppPaths
├── state.rs       сохранение/список/удаление копий .torrent
├── theme.rs       встроенные палитры, загрузка и разбор кастомных тем
├── toml_lite.rs   минимальный TOML-парсер/сериализатор
├── storage.rs     файлы на диске, piece → offset, чтение/запись через границы файлов
├── torrent.rs     парсинг метаинформации, info_hash, санитизация путей
├── bencode.rs     строгий bencode-парсер и поиск байтового диапазона info
├── sha1.rs        SHA-1 (FIPS 180-4) вручную
└── util.rs        hex, percent-encoding, ~, PRNG, peer_id, очистка текста
tests/
└── e2e.rs         сквозные тесты с локальными трекерами, пирами и App
```

Поток данных:

```
клавиши/CLI ──> App::persistent() ──> add_torrent() ──> spawn_torrent_worker() [поток на торрент]
                  │  │  │                                  │
                  │  │  │                                  ├─> tracker::announce() ──> HTTP/HTTPS/UDP
                  │  │  │                                  ├─> peer::download_from_peer() ──> TCP/MSE
                  │  │  │                                  │         │  upload по REQUEST / PEX
                  │  │  │                                  │         ▼
                  │  │  │                                  │   shared::TorrentShared (Storage, have)
                  │  │  │                                  │         ▲
                  │  │  └─> Dht::start() ──> UDP KRPC ─────┘         │
                  │  └────> Server::start() ──> TCP listener ──> serve_session() (сидирование)
                  └────────> state::store_torrent() ──> $XDG_DATA_HOME/horsetorrent/torrents/
```

- TUI-поток ничего не блокирует: опрос `crossterm` с таймаутом 80 мс, дренаж событий worker'ов и перерисовка кадра.
- Каждый торрент — отдельный worker-поток; обмен с UI только через `mpsc::Sender<AppEvent>`.
- `NetRuntime` (общий для worker'ов, listener и DHT) хранит `Arc<Killswitch>`, лимиты, глобальные `Pacer`'ы, настройки в атомиках, `Registry` торрентов по `info_hash` и peer book.
- `App::new(download_dir)` оставлен для embedders и старых тестов: in-memory, без listener/DHT/персистентности и с legacy-воркером, который завершается сразу после `Completed`. `App::persistent(paths, settings)` — полноценный режим TUI: загружает темы, слушает порт, запускает DHT и восстанавливает сохранённые торренты.
- При выходе `App::shutdown()` останавливает worker'ы, DHT и listener, отменяет активные сессии и активирует killswitch, после чего терминал восстанавливается.

## Тесты

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt -- --check
```

- 64 юнит-теста библиотеки + 1 тест CLI в `main.rs`: SHA-1 (стандартные векторы, границы паддинга), bencode (валидные/невалидные входы, точный span `info`), парсер торрентов и путей, storage (single/multi-file, кусок через границы файлов), killswitch (TCP/UDP, закрытие живых сокетов, блокировка новых `connect`/`bind_udp`, восстановление после снятия), HTTP/HTTPS/UDP-трекеры (URL, compact/dict/failure, chunked, реальный локальный HTTP-обмен, UDP connect/announce, ошибки и таймауты), MSE (RC4, handshake initiator/responder), PEX, DHT (KRPC-запросы, lookup, killswitch), peer-конвейер, pacing и лимиты, `TorrentShared`/`Registry`, настройки (TOML round-trip, валидация, атомарная запись), темы (палитры, кастомный TOML, fallback), состояние (сохранение/удаление копий), отрисовка UI через `TestBackend`, файловый пикер, горячие клавиши, экран настроек и персистентность.
- 6 сквозных тестов в `tests/e2e.rs` с настоящими локальными трекерами и TCP-пирами:
  1. полный цикл «`.torrent` → анонс → handshake → 3 куска (32 KiB) → SHA-1 → файл на диске» и повторный запуск с мгновенным завершением по уже скачанным данным;
  2. killswitch: активная peer-сессия принудительно закрывается, пока флаг активен — ни одного нового анонса/подключения, после `clear()` загрузка возобновляется и завершается;
  3. интеграция `App::add_torrent` + worker + `drain_events` + защита от повторного добавления по `info_hash`;
  4. `encryption = require`: worker скачивает торрент у MSE-пира и проверяет SHA-1;
  5. сидирование и персистентность: `App::persistent` отдаёт готовый торрент через listener второму клиенту с `encryption = require`, затем новый экземпляр `App::persistent` восстанавливает список из XDG data-каталога, а удаление торрента убирает сохранённую копию;
  6. кастомная тема из `<config>/themes/`, живое изменение порта и настроек на экране `s` с сохранением в `config.toml` и повторной загрузкой.

## Лицензия

BSD 3-Clause, см. [LICENSE](LICENSE).
