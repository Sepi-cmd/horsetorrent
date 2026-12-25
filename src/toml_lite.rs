//! Tiny TOML subset used for `config.toml` and custom themes.
//!
//! Supports comments, `[section]` tables, bare keys, strings with the common
//! escapes, booleans, decimal integers and arrays of scalar values. That is
//! everything HorseTorrent's flat configuration needs without pulling in a
//! full TOML/serde dependency stack.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlValue {
    String(String),
    Int(i64),
    Bool(bool),
    Array(Vec<TomlValue>),
}

impl TomlValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            TomlValue::String(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            TomlValue::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            TomlValue::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[TomlValue]> {
        match self {
            TomlValue::Array(v) => Some(v),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TomlTable {
    values: BTreeMap<String, TomlValue>,
    /// Source line for diagnostics.
    lines: BTreeMap<String, usize>,
}

impl TomlTable {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut table = Self::default();
        let mut section = String::new();

        for (index, raw_line) in text.lines().enumerate() {
            let line_no = index + 1;
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix('[') {
                let name = rest
                    .strip_suffix(']')
                    .ok_or_else(|| format!("TOML строка {line_no}: незакрытая секция"))?
                    .trim();
                if name.is_empty() || !valid_section(name) {
                    return Err(format!(
                        "TOML строка {line_no}: некорректное имя секции «{name}»"
                    ));
                }
                section = name.to_string();
                continue;
            }
            let (raw_key, raw_value) = line
                .split_once('=')
                .ok_or_else(|| format!("TOML строка {line_no}: ожидалось key = value"))?;
            let key = raw_key.trim();
            if !valid_key(key) {
                return Err(format!("TOML строка {line_no}: некорректный ключ «{key}»"));
            }
            let full_key = if section.is_empty() {
                key.to_string()
            } else {
                format!("{section}.{key}")
            };
            if table.values.contains_key(&full_key) {
                return Err(format!(
                    "TOML строка {line_no}: повторяющийся ключ {full_key}"
                ));
            }
            let mut parser = ValueParser::new(raw_value.trim(), line_no);
            let value = parser.parse_value()?;
            parser.skip_ws();
            if !parser.rest().is_empty() {
                return Err(format!(
                    "TOML строка {line_no}: лишние символы после значения"
                ));
            }
            table.values.insert(full_key.clone(), value);
            table.lines.insert(full_key, line_no);
        }
        Ok(table)
    }

    pub fn get(&self, key: &str) -> Option<&TomlValue> {
        self.values.get(key)
    }

    pub fn get_str(&self, key: &str) -> Result<Option<&str>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(TomlValue::String(v)) => Ok(Some(v)),
            Some(_) => Err(format!("TOML: ключ {key} должен быть строкой")),
        }
    }

    pub fn get_i64(&self, key: &str) -> Result<Option<i64>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(TomlValue::Int(v)) => Ok(Some(*v)),
            Some(_) => Err(format!("TOML: ключ {key} должен быть целым числом")),
        }
    }

    pub fn get_bool(&self, key: &str) -> Result<Option<bool>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(TomlValue::Bool(v)) => Ok(Some(*v)),
            Some(_) => Err(format!("TOML: ключ {key} должен быть true/false")),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &TomlValue)> {
        self.values.iter().map(|(k, v)| (k.as_str(), v))
    }

    pub fn line_of(&self, key: &str) -> Option<usize> {
        self.lines.get(key).copied()
    }
}

/// Encodes a TOML basic string with escaping.
pub fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn strip_comment(line: &str) -> &str {
    let mut in_string = false;
    let mut escaped = false;
    for (index, c) in line.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
        } else if c == '#' {
            return &line[..index];
        }
    }
    line
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn valid_section(section: &str) -> bool {
    section.split('.').all(valid_key)
}

struct ValueParser<'a> {
    input: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> ValueParser<'a> {
    fn new(input: &'a str, line: usize) -> Self {
        Self {
            input,
            pos: 0,
            line,
        }
    }

    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.rest().chars().next() {
            if c == ' ' || c == '\t' {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
    }

    fn err(&self, message: impl AsRef<str>) -> String {
        format!("TOML строка {}: {}", self.line, message.as_ref())
    }

    fn parse_value(&mut self) -> Result<TomlValue, String> {
        self.skip_ws();
        let rest = self.rest();
        if rest.starts_with('"') {
            return self.parse_string().map(TomlValue::String);
        }
        if rest.starts_with('[') {
            return self.parse_array();
        }
        let token: String = rest
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != ',' && *c != ']')
            .collect();
        if token.is_empty() {
            return Err(self.err("отсутствует значение"));
        }
        self.pos += token.len();
        match token.as_str() {
            "true" => Ok(TomlValue::Bool(true)),
            "false" => Ok(TomlValue::Bool(false)),
            _ => token
                .parse::<i64>()
                .map(TomlValue::Int)
                .map_err(|_| self.err(format!("некорректное значение «{token}»"))),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let c = self
                .rest()
                .chars()
                .next()
                .ok_or_else(|| self.err("незакрытая строка"))?;
            self.pos += c.len_utf8();
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self
                        .rest()
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("обрыв escape-последовательности"))?;
                    self.pos += esc.len_utf8();
                    match esc {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'u' => {
                            let hex = self
                                .rest()
                                .get(..4)
                                .ok_or_else(|| self.err("неполный \\u-escape"))?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| self.err("некорректный \\u-escape"))?;
                            self.pos += 4;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("недопустимый Unicode-символ"))?;
                            out.push(ch);
                        }
                        other => return Err(self.err(format!("неизвестный escape \\{other}"))),
                    }
                }
                c if c.is_control() && c != '\t' => {
                    return Err(self.err("управляющий символ в строке"));
                }
                c => out.push(c),
            }
        }
    }

    fn parse_array(&mut self) -> Result<TomlValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if let Some(rest) = self.rest().strip_prefix(']') {
                let _ = rest;
                self.pos += 1;
                return Ok(TomlValue::Array(items));
            }
            if self.rest().is_empty() {
                return Err(self.err("незакрытый массив"));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            if self.rest().starts_with(',') {
                self.pos += 1;
            } else if self.rest().starts_with(']') {
                self.pos += 1;
                return Ok(TomlValue::Array(items));
            } else {
                return Err(self.err("в массиве ожидалась ',' или ']'"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sections_scalars_arrays_and_comments() {
        let text = r#"
# comment
title = "hello # not a comment"
[network]
port = 6881
enabled = true
names = ["a", "b#c"]
[ui]
theme = "caucasus-dark"
"#;
        let table = TomlTable::parse(text).unwrap();
        assert_eq!(
            table.get_str("title").unwrap(),
            Some("hello # not a comment")
        );
        assert_eq!(table.get_i64("network.port").unwrap(), Some(6881));
        assert_eq!(table.get_bool("network.enabled").unwrap(), Some(true));
        assert_eq!(table.get_arr_len("network.names"), 2);
        assert_eq!(table.get_str("ui.theme").unwrap(), Some("caucasus-dark"));
        assert!(TomlTable::parse("[bad\n").is_err());
        assert!(TomlTable::parse("a = 1\na = 2\n").is_err());
        assert!(TomlTable::parse("a = nope\n").is_err());
        assert!(TomlTable::parse("a = \"unterminated\n").is_err());
    }

    #[test]
    fn quote_roundtrips_special_characters() {
        let original = "a\"b\\c\nd";
        let table = TomlTable::parse(&format!("x = {}\n", quote(original))).unwrap();
        assert_eq!(table.get_str("x").unwrap(), Some(original));
    }

    trait TestExt {
        fn get_arr_len(&self, key: &str) -> usize;
    }
    impl TestExt for TomlTable {
        fn get_arr_len(&self, key: &str) -> usize {
            self.get(key)
                .and_then(TomlValue::as_array)
                .map_or(0, |a| a.len())
        }
    }
}
