//! HorseTorrent — minimal-dependency BitTorrent TUI client.
//!
//! Dependencies are only `ratatui` + `crossterm`: networking, threads,
//! bencode, SHA-1, HTTP and CLI parsing are all implemented on `std`.

use std::env;
use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{self, Event, KeyEventKind};
use ratatui::DefaultTerminal;

use horsetorrent::app::App;
use horsetorrent::ui;

struct Cli {
    download_dir: PathBuf,
    torrents: Vec<PathBuf>,
}

fn usage() -> &'static str {
    "HorseTorrent — минималистичный BitTorrent-клиент с TUI

ИСПОЛЬЗОВАНИЕ:
    horsetorrent [ОПЦИИ] [FILE.torrent ...]

ОПЦИИ:
    -d, --dir <DIR>   каталог для скачивания (по умолчанию: downloads)
    -h, --help        показать эту справку
    --                считать все следующие аргументы путями к .torrent

ПРИМЕРЫ:
    horsetorrent                        запустить пустой TUI и добавить торрент клавишей a или f
    horsetorrent -d ~/Downloads file.torrent
    horsetorrent --dir /data/torrents *.torrent

ГОРЯЧИЕ КЛАВИШИ:
    a или o      ввести путь к .torrent вручную
    f            встроенный файловый пикер (каталоги и *.torrent)
    K / Ctrl+X   аварийно включить killswitch (мгновенно рвёт все соединения)
    U            снять killswitch (возобновить сеть)
    ↑/↓ или j/k  выбрать торрент в списке
    q / Ctrl+C   выход

ПОДДЕРЖКА СЕТИ:
    HTTP-трекеры (compact и dict-список пиров), IPv4/IPv6-пиры, single-file и
    multi-file торренты, SHA-1 проверка кусков, докачка существующих данных.
    HTTPS-трекеры не поддерживаются: в std нет TLS, а тяжёлые зависимости запрещены.
"
}

fn parse_args<I>(args: I) -> Result<Option<Cli>, String>
where
    I: IntoIterator<Item = String>,
{
    let mut download_dir = PathBuf::from("downloads");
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
            "--" => positional_only = true,
            "-d" | "--dir" => {
                let value = iter
                    .next()
                    .ok_or_else(|| format!("опция {arg} требует путь к каталогу"))?;
                if value.is_empty() {
                    return Err("пустой путь для --dir".into());
                }
                download_dir = PathBuf::from(value);
            }
            other if other.starts_with("--dir=") => {
                let value = &other["--dir=".len()..];
                if value.is_empty() {
                    return Err("пустой путь для --dir".into());
                }
                download_dir = PathBuf::from(value);
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(format!("неизвестная опция {other}"));
            }
            _ => torrents.push(PathBuf::from(arg)),
        }
    }

    Ok(Some(Cli {
        download_dir,
        torrents,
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

    if let Err(e) = run(cli) {
        eprintln!("HorseTorrent: {e}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let mut app = App::new(cli.download_dir);
    for path in &cli.torrents {
        app.add_torrent_from_cli(path);
    }

    let mut terminal =
        ratatui::try_init().map_err(|e| format!("не удалось инициализировать терминал: {e}"))?;
    let result = event_loop(&mut terminal, &mut app);

    // Stop workers and close every active socket (also works on draw errors).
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
        let cli = parse_args(args(&["-d", "/tmp/dl", "a.torrent", "b.torrent"]))
            .unwrap()
            .unwrap();
        assert_eq!(cli.download_dir, PathBuf::from("/tmp/dl"));
        assert_eq!(
            cli.torrents,
            vec![PathBuf::from("a.torrent"), PathBuf::from("b.torrent")]
        );

        let cli = parse_args(args(&["--dir=/data", "--", "-strange.torrent"]))
            .unwrap()
            .unwrap();
        assert_eq!(cli.download_dir, PathBuf::from("/data"));
        assert_eq!(cli.torrents, vec![PathBuf::from("-strange.torrent")]);

        assert!(parse_args(args(&["--help"])).unwrap().is_none());
        assert!(parse_args(args(&["--dir"])).is_err());
        assert!(parse_args(args(&["--nope"])).is_err());
        assert!(parse_args(args(&["--dir="])).is_err());
    }
}
