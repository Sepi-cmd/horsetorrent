//! ratatui rendering: torrent table, details, log panel, status/killswitch bar,
//! path input, built-in file picker and settings screen. All colours come from
//! the active `Theme` (two built-ins plus custom TOML themes).

use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::app::{App, FilePicker, InputMode, SettingField, TorrentRow, SETTINGS_ROWS};
use crate::model::TorrentStatus;
use crate::theme::Theme;
use crate::util::sanitize_text;

const BAR_WIDTH: usize = 8;

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let theme = app.theme();

    if area.width < 72 || area.height < 14 {
        frame.buffer_mut().set_style(area, theme.root_style());
        let (message, style) = if app.kill.is_active() {
            (
                " KILLSWITCH ACTIVE — сеть заблокирована. Увеличьте терминал (минимум 72×14), чтобы снять блокировку (U).",
                Style::default()
                    .fg(Color::White)
                    .bg(theme.error)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            (
                " Терминал слишком мал для HorseTorrent: нужно минимум 72×14.",
                Style::default()
                    .fg(theme.warning)
                    .bg(theme.bg)
                    .add_modifier(Modifier::BOLD),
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

    frame.buffer_mut().set_style(area, theme.root_style());

    let chunks = Layout::vertical([
        Constraint::Length(1), // header / killswitch banner
        Constraint::Min(5),    // torrent table + selected details
        Constraint::Length(7), // log panel
        Constraint::Length(1), // status line with killswitch indicator and hotkeys
    ])
    .split(area);

    draw_header(frame, app, chunks[0], theme);

    let main = Layout::vertical([Constraint::Min(4), Constraint::Length(1)]).split(chunks[1]);
    draw_table(frame, app, main[0], theme);
    draw_details(frame, app, main[1], theme);
    draw_logs(frame, app, chunks[2], theme);
    draw_status(frame, app, chunks[3], theme);

    match &app.mode {
        InputMode::Normal => {}
        InputMode::PathInput { buffer } => draw_path_popup(frame, area, buffer, theme),
        InputMode::FilePicker(picker) => draw_picker_popup(frame, area, picker, theme),
        InputMode::Settings { selected, editing } => {
            draw_settings_popup(frame, area, app, *selected, editing.as_deref(), theme)
        }
    }
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect, theme: &Theme) {
    if app.kill.is_active() {
        let line = Line::from(vec![
            Span::styled(
                " KILLSWITCH ACTIVE ",
                Style::default()
                    .fg(Color::White)
                    .bg(theme.error)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  сеть заблокирована · U — снять · q — выход",
                Style::default()
                    .fg(theme.text)
                    .bg(theme.button_bg)
                    .add_modifier(Modifier::BOLD),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(theme.button_bg)),
            area,
        );
    } else {
        let line = Line::from(vec![
            Span::styled(" HorseTorrent ", theme.title_style()),
            Span::styled(
                format!(
                    "  BitTorrent TUI · торрентов: {} · тема: {} · K / Ctrl+X — killswitch · s — настройки",
                    app.torrents.len(),
                    theme.name
                ),
                Style::default().fg(theme.muted).bg(theme.bg),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(line).style(Style::default().bg(theme.bg)),
            area,
        );
    }
}

fn draw_table(frame: &mut Frame, app: &App, area: Rect, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.frame).bg(theme.list_bg))
        .style(Style::default().bg(theme.list_bg))
        .title(Span::styled(" Торренты ", theme.title_style()));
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
                    .fg(theme.warning)
                    .bg(theme.list_bg)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(Span::styled(
                "a или o — ввести путь к .torrent-файлу",
                Style::default().fg(theme.muted).bg(theme.list_bg),
            )),
            Line::from(Span::styled(
                "f — выбрать .torrent встроенным файловым пикером",
                Style::default().fg(theme.muted).bg(theme.list_bg),
            )),
            Line::from(Span::styled(
                "s — настройки · t — сменить тему · список восстанавливается автоматически",
                Style::default().fg(theme.muted).bg(theme.list_bg),
            )),
        ];
        frame.render_widget(
            Paragraph::new(text)
                .alignment(Alignment::Center)
                .wrap(Wrap { trim: true })
                .style(Style::default().bg(theme.list_bg)),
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
            .fg(theme.warning)
            .bg(theme.list_bg)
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
        .map(|(index, torrent)| torrent_row(torrent, index == app.selected, index % 2 == 1, theme))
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

fn torrent_row(t: &TorrentRow, selected: bool, alt: bool, theme: &Theme) -> Row<'static> {
    let row_bg = if selected {
        theme.selection_bg
    } else if alt {
        theme.alt_row
    } else {
        theme.list_bg
    };
    let base = if selected {
        Style::default()
            .fg(theme.selection_text)
            .bg(theme.selection_bg)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.list_text).bg(row_bg)
    };
    let status_color = status_color(t.status, theme);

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
            Style::default()
                .fg(status_color)
                .bg(row_bg)
                .add_modifier(if selected {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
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

fn draw_details(frame: &mut Frame, app: &App, area: Rect, theme: &Theme) {
    let base = Style::default().bg(theme.bg);
    let line = match app.torrents.get(app.selected) {
        Some(t) => {
            let status = if t.status == TorrentStatus::Completed {
                "Готово · сидирование"
            } else {
                t.status.label()
            };
            Line::from(vec![
                Span::styled(" Выбран: ", Style::default().fg(theme.faint).bg(theme.bg)),
                Span::styled(
                    sanitize_text(&t.name, 60),
                    Style::default()
                        .fg(theme.text)
                        .bg(theme.bg)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        " · sha1 {}… · куски {}/{} · {} / {} байт · отдано {} · {} · {}",
                        &t.info_hash[..12.min(t.info_hash.len())],
                        t.verified_pieces,
                        t.piece_count,
                        t.downloaded,
                        t.total,
                        fmt_bytes_compact(t.uploaded),
                        status,
                        sanitize_text(&t.path.display().to_string(), 80),
                    ),
                    Style::default().fg(theme.muted).bg(theme.bg),
                ),
            ])
        }
        None => Line::from(Span::styled(
            " Торренты не добавлены · a / o — путь · f — файловый пикер · s — настройки",
            Style::default().fg(theme.faint).bg(theme.bg),
        )),
    };
    frame.render_widget(Paragraph::new(line).style(base), area);
}

fn draw_logs(frame: &mut Frame, app: &App, area: Rect, theme: &Theme) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.frame).bg(theme.list_bg))
        .style(Style::default().bg(theme.list_bg))
        .title(Span::styled(" Журнал ", theme.title_style()));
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
                Style::default().fg(theme.faint).bg(theme.list_bg),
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
        .map(|entry| Line::from(Span::styled(format!(" {entry}"), log_style(entry, theme))))
        .collect();

    frame.render_widget(Paragraph::new(Text::from(lines)), inner);
}

fn log_style(entry: &str, theme: &Theme) -> Style {
    let lower = entry.to_lowercase();
    if entry.contains("KILLSWITCH") || lower.contains("killswitch активен") {
        Style::default()
            .fg(theme.error)
            .bg(theme.list_bg)
            .add_modifier(Modifier::BOLD)
    } else if lower.contains("ошибка")
        || lower.contains("не удалось")
        || lower.contains("не прошёл")
        || lower.contains("не удался")
        || lower.contains("не запущен")
        || lower.contains("не изменена")
        || lower.contains("отклон")
    {
        Style::default().fg(theme.warning).bg(theme.list_bg)
    } else if lower.contains("завершена")
        || lower.contains("уже на диске")
        || lower.contains("сидирование")
        || lower.contains("восстановлено")
    {
        Style::default().fg(theme.ok).bg(theme.list_bg)
    } else {
        Style::default().fg(theme.list_text).bg(theme.list_bg)
    }
}

fn draw_status(frame: &mut Frame, app: &App, area: Rect, theme: &Theme) {
    let line = if app.kill.is_active() {
        Line::from(vec![
            Span::styled(
                " KILLSWITCH: ON ",
                Style::default()
                    .fg(Color::White)
                    .bg(theme.error)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  U — снять · q — выход · сеть заблокирована",
                Style::default().fg(theme.error).bg(theme.bg),
            ),
        ])
    } else {
        Line::from(vec![
            Span::styled(
                " killswitch: off ",
                Style::default()
                    .fg(theme.bg)
                    .bg(theme.ok)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  K стоп · a/o путь · f пикер · s настройки · t тема · ↑↓ выбор · q выход",
                Style::default().fg(theme.muted).bg(theme.bg),
            ),
        ])
    };
    frame.render_widget(
        Paragraph::new(line).style(Style::default().bg(theme.bg)),
        area,
    );
}

fn draw_path_popup(frame: &mut Frame, area: Rect, buffer: &str, theme: &Theme) {
    let width = area.width.saturating_sub(4).min(76);
    let height = 7;
    let popup = centered_rect(area, width, height);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.frame).bg(theme.list_bg))
        .style(Style::default().bg(theme.list_bg))
        .title(Span::styled(
            " Добавить .torrent по пути ",
            theme.title_style(),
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
            Style::default().fg(theme.muted).bg(theme.list_bg),
        )),
        Line::from(vec![
            Span::styled(" › ", Style::default().fg(theme.accent).bg(theme.list_bg)),
            Span::styled(
                visible,
                Style::default()
                    .fg(theme.text)
                    .bg(theme.list_bg)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("▌", Style::default().fg(theme.accent).bg(theme.list_bg)),
        ]),
        Line::from(Span::styled(
            " Enter — добавить · Esc — отмена · Ctrl+U — очистить",
            Style::default().fg(theme.faint).bg(theme.list_bg),
        )),
    ];
    frame.render_widget(
        Paragraph::new(text).style(Style::default().bg(theme.list_bg)),
        inner,
    );
}

fn draw_picker_popup(frame: &mut Frame, area: Rect, picker: &FilePicker, theme: &Theme) {
    let width = area.width.saturating_sub(8).clamp(56, 86).min(area.width);
    let height = area.height.saturating_sub(4).clamp(10, 22).min(area.height);
    let popup = centered_rect(area, width, height);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.frame).bg(theme.list_bg))
        .style(Style::default().bg(theme.list_bg))
        .title(Span::styled(
            " Файловый пикер: только каталоги и *.torrent ",
            theme.title_style(),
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
                .fg(theme.link)
                .bg(theme.list_bg)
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
                    Style::default().fg(theme.faint).bg(theme.list_bg),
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
                    theme.selection_style()
                } else if entry.is_dir {
                    Style::default().fg(theme.link).bg(theme.list_bg)
                } else {
                    Style::default().fg(theme.list_text).bg(theme.list_bg)
                };
                // Pad the highlight to the full popup width (approximate for wide glyphs).
                lines.push(Line::from(Span::styled(fit_chars(&label, width), style)));
            }
            frame.render_widget(Paragraph::new(Text::from(lines)), rows[1]);
        }
    }

    let footer = match &picker.error {
        Some(err) => Line::from(Span::styled(
            format!(" Ошибка: {}", sanitize_text(err, 200)),
            Style::default()
                .fg(theme.error)
                .bg(theme.list_bg)
                .add_modifier(Modifier::BOLD),
        )),
        None => Line::from(Span::styled(
            " Enter — выбрать · Backspace — вверх · ↑↓/j/k · Esc — отмена",
            Style::default().fg(theme.faint).bg(theme.list_bg),
        )),
    };
    frame.render_widget(
        Paragraph::new(footer).style(Style::default().bg(theme.list_bg)),
        rows[2],
    );
}

fn draw_settings_popup(
    frame: &mut Frame,
    area: Rect,
    app: &App,
    selected: usize,
    editing: Option<&str>,
    theme: &Theme,
) {
    let width = area.width.saturating_sub(4).clamp(64, 88).min(area.width);
    let height = (SETTINGS_ROWS as u16 + 5).min(area.height);
    let popup = centered_rect(area, width, height);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.frame).bg(theme.list_bg))
        .style(Style::default().bg(theme.list_bg))
        .title(Span::styled(
            " Настройки HorseTorrent ",
            theme.title_style(),
        ));
    let inner = block.inner(popup);
    frame.render_widget(block, popup);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let sections = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(SETTINGS_ROWS as u16),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .split(inner);

    let selected = selected.min(SETTINGS_ROWS - 1);
    let header = if editing.is_some() {
        " Редактирование значения: Enter — применить · Esc — отмена"
    } else {
        " Изменения применяются сразу и сохраняются в config.toml"
    };
    frame.render_widget(
        Paragraph::new(Span::styled(
            header,
            Style::default()
                .fg(if editing.is_some() {
                    theme.accent
                } else {
                    theme.muted
                })
                .bg(theme.list_bg),
        ))
        .style(Style::default().bg(theme.list_bg)),
        sections[0],
    );

    let row_width = sections[1].width as usize;
    let mut lines = Vec::with_capacity(SETTINGS_ROWS);
    for (index, field) in SettingField::ALL.iter().enumerate() {
        let is_selected = index == selected;
        let style = if is_selected {
            theme.selection_style()
        } else {
            Style::default().fg(theme.list_text).bg(if index % 2 == 1 {
                theme.alt_row
            } else {
                theme.list_bg
            })
        };
        let prefix = format!(" {} ", field.label());
        let prefix_width = prefix.chars().count();
        let value_width = row_width.saturating_sub(prefix_width);
        let value_text = if is_selected {
            match editing {
                Some(buffer) => format!("{}▌", tail_fit(buffer, value_width.saturating_sub(1))),
                None => field.value(&app.settings),
            }
        } else {
            field.value(&app.settings)
        };
        let shown = fit_chars(&value_text, value_width);
        let text = format!("{prefix}{shown}");
        lines.push(Line::from(Span::styled(fit_chars(&text, row_width), style)));
    }
    frame.render_widget(Paragraph::new(Text::from(lines)), sections[1]);

    let hint = format!(" {} ", SettingField::ALL[selected].hint());
    frame.render_widget(
        Paragraph::new(Span::styled(
            hint,
            Style::default().fg(theme.link).bg(theme.list_bg),
        ))
        .style(Style::default().bg(theme.list_bg)),
        sections[2],
    );

    let footer = if editing.is_some() {
        " Enter — применить · Esc — отмена · Backspace · Ctrl+U очистить"
    } else {
        " ↑↓/j/k выбор · Enter/→ изменить/переключить · ← назад · Esc закрыть"
    };
    frame.render_widget(
        Paragraph::new(Span::styled(
            footer,
            Style::default().fg(theme.faint).bg(theme.list_bg),
        ))
        .style(Style::default().bg(theme.list_bg)),
        sections[3],
    );
}

fn centered_rect(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

fn fit_chars(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= width {
        let mut out = text.to_string();
        out.push_str(&" ".repeat(width - count));
        out
    } else {
        text.chars().take(width).collect()
    }
}

fn tail_fit(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    format!(
        "…{}",
        text.chars().skip(count - (width - 1)).collect::<String>()
    )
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

fn status_color(status: TorrentStatus, theme: &Theme) -> Color {
    match status {
        TorrentStatus::Downloading => theme.accent,
        TorrentStatus::Completed => theme.ok,
        TorrentStatus::Paused => theme.warning,
        TorrentStatus::Error => theme.error,
        TorrentStatus::Announcing | TorrentStatus::Connecting => theme.link,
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
            uploaded: 131_072,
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
        assert!(text.contains("отдано 128K"));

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
    fn renders_settings_popup_with_values_and_edit_cursor() {
        let mut app = test_app();
        app.mode = InputMode::Settings {
            selected: 1,
            editing: None,
        };
        let text = buffer_text(&render(&app, 100, 30));
        assert!(text.contains("Настройки HorseTorrent"));
        assert!(text.contains("Порт прослушивания"));
        assert!(text.contains("6881"));
        assert!(text.contains("Шифрование"));
        assert!(text.contains("prefer"));
        assert!(text.contains("Лимит загрузки"));
        assert!(text.contains("config.toml"));

        app.mode = InputMode::Settings {
            selected: 8,
            editing: Some("/tmp/downloads".into()),
        };
        let text = buffer_text(&render(&app, 100, 30));
        assert!(text.contains("/tmp/downloads▌"));
        assert!(text.contains("Enter — применить"));
    }

    #[test]
    fn renders_with_active_theme_colors() {
        let mut app = test_app();
        let dark_bg = app.theme().bg;
        let buffer = render(&app, 100, 30);
        assert!(buffer.content.iter().any(|cell| cell.bg == dark_bg));

        app.cycle_theme(1);
        let light_bg = app.theme().bg;
        assert_ne!(dark_bg, light_bg);
        let buffer = render(&app, 100, 30);
        assert!(buffer.content.iter().any(|cell| cell.bg == light_bg));
        assert!(buffer_text(&buffer).contains("caucasus-light"));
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
