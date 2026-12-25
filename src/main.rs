//! HorseTorrent — minimal-dependency BitTorrent TUI client.
//!
//! Networking, threads, bencode, SHA-1, HTTP/HTTPS, UDP trackers, DHT, PEX,
//! MSE/PE, TOML config/themes and CLI parsing are implemented on `std` plus
//! the small `ratatui`/`crossterm`/`rustls`/`webpki-roots` set.

use std::env;
use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{self, Event, KeyEventKind};
use ratatui::DefaultTerminal;

use horsetorrent::app::App;
use horsetorrent::settings::{AppPaths, Settings};
use horsetorrent::ui;
use horsetorrent::util::expand_tilde;

struct Cli {
    download_dir: Option<PathBuf>,
    config: Option<PathBuf>,
    torrents: Vec<PathBuf>,
    version: bool,
}

fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn usage() -> &'static str {
    "HorseTorrent — минималистичный BitTorrent-клиент с TUI

ИСПОЛЬЗОВАНИЕ:
    horsetorrent [ОПЦИИ] [FILE.torrent ...]

ОПЦИИ:
    -d, --dir <DIR>      каталог для скачивания (переопределяет настройки)
    -c, --config <FILE>  файл конфигурации TOML (по умолчанию XDG config)
    -V, --version        показать версию
    -h, --help           показать эту справку
    --                   считать все следующие аргументы путями к .torrent

ПРИМЕРЫ:
    horsetorrent                        запустить TUI (список торрентов восстановится)
    horsetorrent -d ~/Downloads file.torrent
    horsetorrent --config ./my.toml --dir /data/torrents *.torrent

ГОРЯЧИЕ КЛАВИШИ:
    a или o      ввести путь к .torrent вручную
    f            встроенный файловый пикер (каталоги и *.torrent)
    s            настройки (тема, порт, шифрование, DHT/PEX/UDP, лимиты, каталог)
    t            переключить тему (caucasus-dark / caucasus-light / кастомные)
    d / Delete   убрать выбранный торрент из списка (файлы остаются на диске)
    K / Ctrl+X   аварийно включить killswitch (мгновенно рвёт все соединения)
    U            снять killswitch (возобновить сеть)
    ↑/↓ или j/k  выбрать торрент в списке
    q / Ctrl+C   выход

СЕТЬ И ВОЗМОЖНОСТИ:
    • HTTP/HTTPS-трекеры (BEP 3/23; TLS через rustls + webpki-roots) и UDP-трекеры (BEP 15)
    • MSE/PE шифрование (plaintext / prefer / require), RC4 + DH-768 без внешних крипто-крейтов
    • Mainline DHT (BEP 5) и Peer Exchange (BEP 10/12)
    • сидирование после завершения загрузки встроенным TCP-listener
    • глобальные лимиты скорости загрузки/отдачи (КиБ/с)
    • SHA-1 проверка кусков, single-file и multi-file торренты, докачка существующих данных
    • сохранение списка торрентов и восстановление при запуске; настройки в config.toml
    • две встроенные темы (caucasus-dark, caucasus-light) и кастомные TOML-темы
      в <config_dir>/horsetorrent/themes/<имя>.toml

КОНФИГУРАЦИЯ:
    $XDG_CONFIG_HOME/horsetorrent/config.toml  (или ~/.config/horsetorrent/config.toml)
    $XDG_DATA_HOME/horsetorrent/torrents/      (или ~/.local/share/horsetorrent/torrents/)
"
}

fn parse_args<I>(args: I) -> Result<Option<Cli>, String>
where
    I: IntoIterator<Item = String>,
{
    let mut download_dir = None;
    let mut config = None;
    let mut torrents = Vec::new();
    let mut positional_only = false;
    let mut iter = args.into_iter();

    while let Some(arg) = iter.next() {
        if positional_only {
            torrents.push(PathBuf::from(arg));
            continue;
        }
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "-V" | "--version" => {
                return Ok(Some(Cli {
                    download_dir: None,
                    config: None,
                    torrents: Vec::new(),
                    version: true,
                }))
            }
            "--" => positional_only = true,
            "-d" | "--dir" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("опция {arg} требует путь к каталогу"))?;
                if value.is_empty() {
                    return Err("пустой путь для --dir".into());
                }
                download_dir = Some(PathBuf::from(value));
            }
            other if other.starts_with("--dir=") => {
                let value = &other["--dir=".len()..];
                if value.is_empty() {
                    return Err("пустой путь для --dir".into());
                }
                download_dir = Some(PathBuf::from(value));
            }
            "-c" | "--config" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("опция {arg} требует путь к файлу"))?;
                if value.is_empty() {
                    return Err("пустой путь для --config".into());
                }
                config = Some(PathBuf::from(value));
            }
            other if other.starts_with("--config=") => {
                let value = &other["--config=".len()..];
                if value.is_empty() {
                    return Err("пустой путь для --config".into());
                }
                config = Some(PathBuf::from(value));
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(format!("неизвестная опция {other}"));
            }
            _ => torrents.push(PathBuf::from(arg)),
        }
    }

    Ok(Some(Cli {
        download_dir,
        config,
        torrents,
        version: false,
    }))
}

fn main() {
    let cli = match parse_args(env::args().skip(1)) {
        Ok(Some(cli)) => cli,
        Ok(None) => {
            print!("{}", usage());
            return;
        }
        Err(e) => {
            eprintln!("Ошибка аргументов: {e}\n");
            eprint!("{}", usage());
            std::process::exit(2);
        }
    };
    if cli.version {
        println!("horsetorrent {}", version());
        return;
    }

    if let Err(e) = run(cli) {
        eprintln!("HorseTorrent: {e}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let mut paths = AppPaths::discover();
    if let Some(config) = cli.config {
        paths.override_config(config);
    }
    let mut settings =
        Settings::load(&paths.config_file).map_err(|e| format!("конфигурация: {e}"))?;
    if let Some(dir) = cli.download_dir {
        settings.download_dir = expand_tilde(&dir.to_string_lossy());
    }
    settings.sanitize();
    let mut app = App::persistent(paths, settings);
    for path in &cli.torrents {
        let expanded = expand_tilde(&path.to_string_lossy());
        app.add_torrent_from_cli(&expanded);
    }

    let mut terminal =
        ratatui::try_init().map_err(|e| format!("не удалось инициализировать терминал: {e}"))?;
    let result = event_loop(&mut terminal, &mut app);

    // Stop workers, listener, DHT and close every active socket.
    app.shutdown();
    ratatui::restore();
    result
}

fn event_loop(terminal: &mut DefaultTerminal, app: &mut App) -> Result<(), String> {
    loop {
        app.drain_events();
        terminal
            .draw(|frame| ui::draw(frame, app))
            .map_err(|e| format!("ошибка отрисовки TUI: {e}"))?;

        if event::poll(Duration::from_millis(80)).map_err(|e| format!("опрос ввода: {e}"))?
        {
            match event::read().map_err(|e| format!("чтение ввода: {e}"))? {
                Event::Key(key)
                    if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                {
                    app.on_key(key);
                }
                _ => {}
            }
        }

        if app.should_quit {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_flags_and_positional_paths() {
        let cli = parse_args(args(&[
            "-d",
            "/tmp/dl",
            "--config",
            "/tmp/horse.toml",
            "a.torrent",
            "b.torrent",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(cli.download_dir, Some(PathBuf::from("/tmp/dl")));
        assert_eq!(cli.config, Some(PathBuf::from("/tmp/horse.toml")));
        assert!(!cli.version);
        assert_eq!(
            cli.torrents,
            vec![PathBuf::from("a.torrent"), PathBuf::from("b.torrent")]
        );

        let cli = parse_args(args(&[
            "--dir=/data",
            "--config=/etc/horsetorrent.toml",
            "--",
            "-strange.torrent",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(cli.download_dir, Some(PathBuf::from("/data")));
        assert_eq!(cli.config, Some(PathBuf::from("/etc/horsetorrent.toml")));
        assert_eq!(cli.torrents, vec![PathBuf::from("-strange.torrent")]);

        assert!(parse_args(args(&["--help"])).unwrap().is_none());
        assert!(parse_args(args(&["--dir"])).is_err());
        assert!(parse_args(args(&["--config"])).is_err());
        assert!(parse_args(args(&["--nope"])).is_err());
        assert!(parse_args(args(&["--dir="])).is_err());
        assert!(parse_args(args(&["--config="])).is_err());

        let cli = parse_args(args(&["--version"])).unwrap().unwrap();
        assert!(cli.version);
        assert!(cli.torrents.is_empty());
    }
}
