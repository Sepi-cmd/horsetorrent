//! ratatui rendering: torrent table, details, log panel, status/killswitch bar
//! and the two built-in modals (path input and file picker).

use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::app::{App, FilePicker, InputMode, TorrentRow};
use crate::model::TorrentStatus;
use crate::util::sanitize_text;

const BAR_WIDTH: usize = 8;

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();

    if area.width < 72 || area.height < 14 {
        let (message, style) = if app.kill.is_active() {
            (
                " KILLSWITCH ACTIVE — сеть заблокирована. Увеличьте терминал (минимум 72×14), чтобы снять блокировку (U).",
                Style::default().fg(Color::White).bg(Color::Red).add_modifier(Modifier::BOLD),
            )
        } else {
            (
                " Терминал слишком мал для HorseTorrent: нужно минимум 72×14.",
                Style::default().fg(Color::Yellow),
            )
        };
        frame.render_widget(
            Paragraph::new(message)
                .wrap(Wrap { trim: true })
                .style(style),
            area,
        );
        return;
    }

    let chunks = Layout::vertical([
        Constraint::Length(1), // header / killswitch banner
        Constraint::Min(5),    // torrent table + selected details
        Constraint::Length(7), // log panel
        Constraint::Length(1), // status line with killswitch indicator and hotkeys
    ])
    .split(area);

    draw_header(frame, app, chunks[0]);

    let main = Layout::vertical([Constraint::Min(4), Constraint::Length(1)]).split(chunks[1]);
    draw_table(frame, app, main[0]);
    draw_details(frame, app, main[1]);
    draw_logs(frame, app, chunks[2]);
    draw_status(frame, app, chunks[3]);

    match &app.mode {
        InputMode::Normal => {}
        InputMode::PathInput { buffer } => draw_path_popup(frame, area, buffer),
        InputMode::FilePicker(picker) => draw_picker_popup(frame, area, picker),
    }
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    if app.kill.is_active() {
        let line = Line::from(vec![
            Span::styled(
                " KILLSWITCH ACTIVE ",
                Style::default()
                    .fg(Color::White)
                    .bg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  сеть заблокирована · U — снять · q — выход",
                Style::default()
                    .fg(Color::White)
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(Color::DarkGray)),
            area,
        );
    } else {
        let line = Line::from(vec![
            Span::styled(
                " HorseTorrent ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "  BitTorrent TUI · торрентов: {} · K / Ctrl+X — killswitch",
                    app.torrents.len()
                ),
                Style::default().fg(Color::Gray),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), area);
    }
}

fn draw_table(frame: &mut Frame, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled(
            " Торренты ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.width == 0 || inner.height == 0 {
        return;
    }

    if app.torrents.is_empty() {
        let text = vec![
            Line::from(""),
            Line::from(Span::styled(
                "Нет торрентов",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from("a или o — ввести путь к .torrent-файлу"),
            Line::from("f — выбрать .torrent встроенным файловым пикером"),
            Line::from(
                "Можно также передать путь аргументом: horsetorrent [--dir DIR] file.torrent",
            ),
        ];
        frame.render_widget(
            Paragraph::new(text)
                .alignment(Alignment::Center)
                .wrap(Wrap { trim: true })
                .style(Style::default().fg(Color::Gray)),
            inner,
        );
        return;
    }

    let header = Row::new(vec![
        "Имя",
        "Прогресс",
        "Скачано/всего",
        "Скорость",
        "Пиры",
        "Статус",
    ])
    .style(
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
    );

    let visible = (inner.height as usize).saturating_sub(1);
    let start = if visible == 0 || app.selected < visible {
        0
    } else {
        app.selected + 1 - visible
    };

    let rows: Vec<Row> = app
        .torrents
        .iter()
        .enumerate()
        .skip(start)
        .take(visible)
        .map(|(index, torrent)| torrent_row(torrent, index == app.selected))
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Min(10),
            Constraint::Length(13),
            Constraint::Length(13),
            Constraint::Length(9),
            Constraint::Length(7),
            Constraint::Length(12),
        ],
    )
    .header(header)
    .column_spacing(1);

    frame.render_widget(table, inner);
}

fn torrent_row(t: &TorrentRow, selected: bool) -> Row<'_> {
    let mut base = Style::default().fg(Color::White);
    if selected {
        base = base
            .bg(Color::DarkGray)
            .fg(Color::White)
            .add_modifier(Modifier::BOLD);
    }
    let status_color = status_color(t.status);
    let background = if selected {
        Color::DarkGray
    } else {
        Color::Reset
    };

    // Never show 100% before every byte is actually verified.
    let pct = if t.total > 0 && t.downloaded >= t.total {
        100.0
    } else {
        t.percent().min(99.0)
    };
    let progress = format!("{} {:>3.0}%", progress_bar(pct, BAR_WIDTH), pct);

    let cells = vec![
        Cell::from(t.name.clone()).style(base),
        Cell::from(Line::from(vec![Span::styled(
            progress,
            Style::default().fg(status_color).bg(background),
        )]))
        .style(base),
        Cell::from(format!(
            "{}/{}",
            fmt_bytes_compact(t.downloaded),
            fmt_bytes_compact(t.total)
        ))
        .style(base),
        Cell::from(fmt_speed(t.speed_bps)).style(base),
        Cell::from(format!("{}/{}", t.peers_connected, t.peers_known)).style(base),
        Cell::from(t.status.label()).style(base.fg(status_color)),
    ];
    Row::new(cells)
}

fn draw_details(frame: &mut Frame, app: &App, area: Rect) {
    let line = match app.torrents.get(app.selected) {
        Some(t) => Line::from(vec![
            Span::styled(" Выбран: ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                sanitize_text(&t.name, 60),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    " · sha1 {}… · куски {}/{} · {} / {} байт · {} · {}",
                    &t.info_hash[..12.min(t.info_hash.len())],
                    t.verified_pieces,
                    t.piece_count,
                    t.downloaded,
                    t.total,
                    t.status.label(),
                    sanitize_text(&t.path.display().to_string(), 80),
                ),
                Style::default().fg(Color::Gray),
            ),
        ]),
        None => Line::from(Span::styled(
            " Торренты не добавлены · a / o — путь · f — файловый пикер",
            Style::default().fg(Color::DarkGray),
        )),
    };
    frame.render_widget(Paragraph::new(line), area);
}

fn draw_logs(frame: &mut Frame, app: &App, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled(
            " Журнал ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let height = inner.height as usize;
    if app.logs.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                " Пока нет событий.",
                Style::default().fg(Color::DarkGray),
            )),
            inner,
        );
        return;
    }

    let lines: Vec<Line> = app
        .logs
        .iter()
        .rev()
        .take(height)
        .rev()
        .map(|entry| {
            let style = if entry.contains("KILLSWITCH") {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else if entry.contains("ошибка")
                || entry.contains("не удалось")
                || entry.contains("не прошёл")
                || entry.contains("не удался")
            {
                Style::default().fg(Color::Yellow)
            } else if entry.contains("завершена") || entry.contains("уже на диске")
            {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::Gray)
            };
            Line::from(Span::styled(format!(" {entry}"), style))
        })
        .collect();

    frame.render_widget(Paragraph::new(Text::from(lines)), inner);
}

fn draw_status(frame: &mut Frame, app: &App, area: Rect) {
    let line = if app.kill.is_active() {
        Line::from(vec![
            Span::styled(
                " KILLSWITCH: ON ",
                Style::default()
                    .fg(Color::White)
                    .bg(Color::Red)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  U — снять · q — выход · сеть заблокирована",
                Style::default().fg(Color::Red),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(
                " killswitch: off ",
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  K стоп · a/o путь · f пикер · ↑↓ выбор · q выход",
                Style::default().fg(Color::Gray),
            ),
        ])
    };
    frame.render_widget(Paragraph::new(line), area);
}

fn draw_path_popup(frame: &mut Frame, area: Rect, buffer: &str) {
    let width = area.width.saturating_sub(4).min(76);
    let height = 7;
    let popup = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(Span::styled(
            " Добавить .torrent по пути ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    // Show the tail of long input so the cursor area stays visible.
    let max_chars = (inner.width as usize).saturating_sub(4).max(8);
    let char_count = buffer.chars().count();
    let visible: String = if char_count > max_chars {
        format!(
            "…{}",
            buffer
                .chars()
                .skip(char_count - max_chars)
                .collect::<String>()
        )
    } else {
        buffer.to_string()
    };

    let text = vec![
        Line::from(Span::styled(
            " Путь к файлу .torrent (относительный, абсолютный или ~/…):",
            Style::default().fg(Color::Gray),
        )),
        Line::from(vec![
            Span::styled(" › ", Style::default().fg(Color::Cyan)),
            Span::styled(
                visible,
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("▌", Style::default().fg(Color::Cyan)),
        ]),
        Line::from(Span::styled(
            " Enter — добавить · Esc — отмена · Ctrl+U — очистить",
            Style::default().fg(Color::DarkGray),
        )),
    ];
    frame.render_widget(Paragraph::new(text), inner);
}

fn draw_picker_popup(frame: &mut Frame, area: Rect, picker: &FilePicker) {
    let width = area.width.saturating_sub(8).clamp(56, 86).min(area.width);
    let height = area.height.saturating_sub(4).clamp(10, 22).min(area.height);
    let popup = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan))
        .title(Span::styled(
            " Файловый пикер: только каталоги и *.torrent ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .split(inner);

    let cwd = sanitize_text(&picker.cwd.display().to_string(), 300);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!(" {cwd}"),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ))),
        rows[0],
    );

    let list_height = rows[1].height as usize;
    if list_height > 0 {
        if picker.entries.is_empty() {
            frame.render_widget(
                Paragraph::new(Span::styled(
                    " (пусто: здесь нет подкаталогов и .torrent-файлов)",
                    Style::default().fg(Color::DarkGray),
                )),
                rows[1],
            );
        } else {
            let selected = picker.selected.min(picker.entries.len() - 1);
            let start = if selected >= list_height {
                selected + 1 - list_height
            } else {
                0
            };
            let width = rows[1].width as usize;
            let mut lines = Vec::new();
            for (index, entry) in picker
                .entries
                .iter()
                .enumerate()
                .skip(start)
                .take(list_height)
            {
                let is_selected = index == selected;
                let prefix = if entry.is_dir { " ▸ " } else { "   " };
                let suffix = if entry.is_dir { "/" } else { "" };
                let label = format!("{prefix}{}{suffix}", entry.name);
                let style = if is_selected {
                    Style::default()
                        .fg(Color::Black)
                        .bg(Color::Cyan)
                        .add_modifier(Modifier::BOLD)
                } else if entry.is_dir {
                    Style::default().fg(Color::LightBlue)
                } else {
                    Style::default().fg(Color::White)
                };
                // Pad the highlight to the full popup width (approximate for wide glyphs).
                let pad = width.saturating_sub(label.chars().count());
                lines.push(Line::from(Span::styled(
                    format!("{label}{}", " ".repeat(pad)),
                    style,
                )));
            }
            frame.render_widget(Paragraph::new(Text::from(lines)), rows[1]);
        }
    }

    let footer = match &picker.error {
        Some(err) => Line::from(Span::styled(
            format!(" Ошибка: {}", sanitize_text(err, 200)),
            Style::default().fg(Color::Red),
        )),
        None => Line::from(Span::styled(
            " Enter — выбрать · Backspace — вверх · ↑↓/j/k · Esc — отмена",
            Style::default().fg(Color::DarkGray),
        )),
    };
    frame.render_widget(Paragraph::new(footer), rows[2]);
}

pub fn progress_bar(percent: f64, width: usize) -> String {
    let percent = percent.clamp(0.0, 100.0);
    let filled = ((percent / 100.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    let mut out = String::with_capacity(width * 3);
    for _ in 0..filled {
        out.push('█');
    }
    for _ in filled..width {
        out.push('░');
    }
    out
}

/// Compact binary size: B, K, M, G, T (at most 5 characters).
pub fn fmt_bytes_compact(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    if bytes < 1024 {
        return format!("{bytes}B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0}{}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1}{}", UNITS[unit])
    } else {
        format!("{value:.2}{}", UNITS[unit])
    }
}

/// Compact transfer rate, e.g. `0B/s`, `842K/s`, `12.3M/s`.
pub fn fmt_speed(bps: f64) -> String {
    if !bps.is_finite() || bps < 1024.0 {
        return format!(
            "{}B/s",
            if bps.is_finite() {
                bps.max(0.0).round() as u64
            } else {
                0
            }
        );
    }
    const UNITS: [&str; 4] = ["K", "M", "G", "T"];
    let mut value = bps / 1024.0;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 {
        format!("{value:.0}{}/s", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1}{}/s", UNITS[unit])
    } else {
        format!("{value:.2}{}/s", UNITS[unit])
    }
}

fn status_color(status: TorrentStatus) -> Color {
    match status {
        TorrentStatus::Downloading => Color::Cyan,
        TorrentStatus::Completed => Color::Green,
        TorrentStatus::Paused => Color::Yellow,
        TorrentStatus::Error => Color::Red,
        TorrentStatus::Announcing | TorrentStatus::Connecting => Color::Magenta,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn test_app() -> App {
        let mut app = App::new(std::path::PathBuf::from("downloads"));
        app.torrents.push(TorrentRow {
            id: 1,
            name: "example-linux.iso".into(),
            info_hash: "0123456789abcdef0123456789abcdef01234567".into(),
            total: 1_048_576,
            downloaded: 524_288,
            verified_pieces: 2,
            piece_count: 4,
            speed_bps: 128.0 * 1024.0,
            peers_known: 12,
            peers_connected: 2,
            status: TorrentStatus::Downloading,
            path: std::path::PathBuf::from("downloads/example-linux.iso"),
        });
        app
    }

    fn render(app: &App, width: u16, height: u16) -> ratatui::buffer::Buffer {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|frame| draw(frame, app)).unwrap();
        terminal.backend().buffer().clone()
    }

    fn buffer_text(buffer: &ratatui::buffer::Buffer) -> String {
        let mut out = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn formats_sizes_speeds_and_bars() {
        assert_eq!(fmt_bytes_compact(0), "0B");
        assert_eq!(fmt_bytes_compact(1023), "1023B");
        assert_eq!(fmt_bytes_compact(1024), "1.00K");
        assert_eq!(fmt_bytes_compact(1024 * 1024), "1.00M");
        assert_eq!(fmt_bytes_compact(12 * 1024 * 1024 + 300 * 1024), "12.3M");
        assert_eq!(fmt_bytes_compact(150 * 1024 * 1024 * 1024), "150G");
        assert_eq!(fmt_speed(0.0), "0B/s");
        assert_eq!(fmt_speed(128.0 * 1024.0), "128K/s");
        assert_eq!(fmt_speed(1.5 * 1024.0 * 1024.0), "1.50M/s");
        assert_eq!(progress_bar(50.0, 8), "████░░░░");
        assert_eq!(progress_bar(100.0, 8), "████████");
        assert_eq!(progress_bar(0.0, 8), "░░░░░░░░");
    }

    #[test]
    fn renders_main_screen_and_killswitch_banner() {
        let mut app = test_app();
        let text = buffer_text(&render(&app, 100, 30));
        assert!(text.contains("example-linux.iso"));
        assert!(text.contains(" 50%"));
        assert!(text.contains("Загрузка"));
        assert!(text.contains("killswitch: off"));

        app.activate_killswitch();
        let text = buffer_text(&render(&app, 100, 30));
        assert!(text.contains("KILLSWITCH ACTIVE"));
        assert!(text.contains("KILLSWITCH: ON"));
        assert!(text.contains("Пауза"));
    }

    #[test]
    fn renders_popups_without_panicking() {
        let mut app = test_app();
        app.mode = InputMode::PathInput {
            buffer: "~/Downloads/test.torrent".into(),
        };
        let text = buffer_text(&render(&app, 100, 30));
        assert!(text.contains("Добавить .torrent по пути"));
        assert!(text.contains("test.torrent"));

        let picker = FilePicker {
            cwd: std::path::PathBuf::from("/tmp"),
            entries: vec![
                crate::app::PickerEntry {
                    name: "..".into(),
                    path: std::path::PathBuf::from("/"),
                    is_dir: true,
                },
                crate::app::PickerEntry {
                    name: "sample.torrent".into(),
                    path: std::path::PathBuf::from("/tmp/sample.torrent"),
                    is_dir: false,
                },
            ],
            selected: 1,
            error: None,
        };
        app.mode = InputMode::FilePicker(picker);
        let text = buffer_text(&render(&app, 100, 30));
        assert!(text.contains("Файловый пикер"));
        assert!(text.contains("sample.torrent"));
    }

    #[test]
    fn tiny_terminal_fallback_and_empty_state() {
        let app = App::new(std::path::PathBuf::from("downloads"));
        let text = buffer_text(&render(&app, 40, 8));
        assert!(text.contains("слишком мал"));
        let text = buffer_text(&render(&app, 100, 30));
        assert!(text.contains("Нет торрентов"));
    }
}
