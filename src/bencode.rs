//! Minimal, strict bencode decoder (BEP 3) with original byte spans.
//!
//! Dictionary entries keep their original order, which lets us hash the exact
//! `info` dictionary bytes from a `.torrent` without re-encoding anything.

const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Dict(Vec<(Vec<u8>, Value)>),
}

impl Value {
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(self.as_bytes()?).ok()
    }

    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&[(Vec<u8>, Value)]> {
        match self {
            Value::Dict(v) => Some(v),
            _ => None,
        }
    }

    pub fn get(&self, key: &[u8]) -> Option<&Value> {
        self.as_dict()?
            .iter()
            .find(|(k, _)| k.as_slice() == key)
            .map(|(_, v)| v)
    }
}

/// Encodes a value as strict bencode (dictionary keys sorted bytewise).
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

pub fn encode_into(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Int(v) => {
            out.push(b'i');
            out.extend_from_slice(v.to_string().as_bytes());
            out.push(b'e');
        }
        Value::Bytes(bytes) => {
            out.extend_from_slice(bytes.len().to_string().as_bytes());
            out.push(b':');
            out.extend_from_slice(bytes);
        }
        Value::List(items) => {
            out.push(b'l');
            for item in items {
                encode_into(item, out);
            }
            out.push(b'e');
        }
        Value::Dict(entries) => {
            out.push(b'd');
            let mut order: Vec<usize> = (0..entries.len()).collect();
            order.sort_by(|&a, &b| entries[a].0.cmp(&entries[b].0));
            for index in order {
                let (key, val) = &entries[index];
                encode_into(&Value::Bytes(key.clone()), out);
                encode_into(val, out);
            }
            out.push(b'e');
        }
    }
}

/// Small builder used by the DHT, tracker and extension protocols.
pub fn dict(entries: &[(&[u8], Value)]) -> Value {
    Value::Dict(
        entries
            .iter()
            .map(|(key, value)| (key.to_vec(), value.clone()))
            .collect(),
    )
}

pub fn bytes(data: impl AsRef<[u8]>) -> Value {
    Value::Bytes(data.as_ref().to_vec())
}

pub fn parse(input: &[u8]) -> Result<Value, String> {
    let mut parser = Parser::new(input);
    let value = parser.parse_value(0)?;
    if parser.pos != input.len() {
        return Err(format!(
            "bencode: лишние данные после значения на байте {}",
            parser.pos
        ));
    }
    Ok(value)
}

/// Returns the byte range `[start, end)` of a value in the *top-level*
/// dictionary. For `key == b"info"` this is the exact data that gets hashed
/// for `info_hash`.
pub fn dict_value_span(input: &[u8], key: &[u8]) -> Result<Option<(usize, usize)>, String> {
    let mut parser = Parser::new(input);
    parser.expect_byte(b'd', "словарь")?;
    loop {
        match parser.peek() {
            Some(b'e') => return Ok(None),
            None => return Err("bencode: неожиданный конец словаря".into()),
            Some(_) => {}
        }
        let entry_key = parser.parse_bytes()?;
        let start = parser.pos;
        parser.parse_value(1)?;
        let end = parser.pos;
        if entry_key == key {
            return Ok(Some((start, end)));
        }
    }
}

struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn expect_byte(&mut self, byte: u8, what: &str) -> Result<(), String> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("bencode: ожидался {what} на байте {}", self.pos))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("bencode: превышена максимальная вложенность".into());
        }
        match self.peek() {
            Some(b'i') => self.parse_int().map(Value::Int),
            Some(b'l') => self.parse_list(depth),
            Some(b'd') => self.parse_dict(depth),
            Some(b'0'..=b'9') => self.parse_bytes().map(Value::Bytes),
            Some(other) => Err(format!(
                "bencode: неожиданный байт 0x{other:02x} на позиции {}",
                self.pos
            )),
            None => Err("bencode: неожиданный конец данных".into()),
        }
    }

    fn parse_int(&mut self) -> Result<i64, String> {
        let start = self.pos;
        self.expect_byte(b'i', "целое число")?;
        let digits_start = self.pos;
        let rel_end = self.data[digits_start..]
            .iter()
            .position(|&b| b == b'e')
            .ok_or_else(|| "bencode: незавершённое целое число".to_string())?;
        let digits_end = digits_start + rel_end;
        let digits = &self.data[digits_start..digits_end];
        self.pos = digits_end + 1;

        let text = std::str::from_utf8(digits)
            .map_err(|_| format!("bencode: некорректное целое на байте {start}"))?;
        let valid = !text.is_empty()
            && text != "-0"
            && !text.starts_with('+')
            && !(text.starts_with('0') && text.len() > 1)
            && !(text.starts_with('-') && text.len() > 2 && text.as_bytes()[1] == b'0')
            && text
                .strip_prefix('-')
                .unwrap_or(text)
                .bytes()
                .all(|b| b.is_ascii_digit());
        if !valid {
            return Err(format!("bencode: некорректное целое «{text}»"));
        }
        text.parse::<i64>()
            .map_err(|_| format!("bencode: целое вне диапазона i64: «{text}»"))
    }

    fn parse_bytes(&mut self) -> Result<Vec<u8>, String> {
        let start = self.pos;
        let mut len: usize = 0;
        let mut digits = 0usize;
        while let Some(b @ b'0'..=b'9') = self.peek() {
            if digits == 1 && len == 0 {
                return Err(format!(
                    "bencode: ведущий ноль в длине строки на байте {start}"
                ));
            }
            len = len
                .checked_mul(10)
                .and_then(|v| v.checked_add((b - b'0') as usize))
                .ok_or_else(|| "bencode: переполнение длины строки".to_string())?;
            self.pos += 1;
            digits += 1;
        }
        if digits == 0 {
            return Err(format!(
                "bencode: ожидалась длина строки на байте {}",
                self.pos
            ));
        }
        self.expect_byte(b':', "':' после длины строки")?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "bencode: переполнение адреса строки".to_string())?;
        if end > self.data.len() {
            return Err(format!(
                "bencode: строка длины {len} выходит за пределы файла"
            ));
        }
        let bytes = self.data[self.pos..end].to_vec();
        self.pos = end;
        Ok(bytes)
    }

    fn parse_list(&mut self, depth: usize) -> Result<Value, String> {
        self.expect_byte(b'l', "список")?;
        let mut items = Vec::new();
        loop {
            match self.peek() {
                Some(b'e') => {
                    self.pos += 1;
                    return Ok(Value::List(items));
                }
                None => return Err("bencode: незавершённый список".into()),
                Some(_) => items.push(self.parse_value(depth + 1)?),
            }
        }
    }

    fn parse_dict(&mut self, depth: usize) -> Result<Value, String> {
        self.expect_byte(b'd', "словарь")?;
        let mut entries: Vec<(Vec<u8>, Value)> = Vec::new();
        loop {
            match self.peek() {
                Some(b'e') => {
                    self.pos += 1;
                    return Ok(Value::Dict(entries));
                }
                None => return Err("bencode: незавершённый словарь".into()),
                Some(_) => {}
            }
            let key = self.parse_bytes()?;
            if entries.iter().any(|(existing, _)| existing == &key) {
                return Err(format!(
                    "bencode: повторяющийся ключ словаря «{}»",
                    String::from_utf8_lossy(&key)
                ));
            }
            let value = self.parse_value(depth + 1)?;
            entries.push((key, value));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_values_and_spans() {
        let raw = b"d8:announce10:http://t/a4:infod6:lengthi5e4:name1:x12:piece lengthi4e6:pieces20:01234567890123456789ee";
        let value = parse(raw).unwrap();
        assert_eq!(
            value.get(b"announce").and_then(Value::as_str),
            Some("http://t/a")
        );
        let (s, e) = dict_value_span(raw, b"info").unwrap().unwrap();
        assert!(raw[s..e].starts_with(b"d6:lengthi5e"));
        assert_eq!(
            value.get(b"info").unwrap().get(b"name").unwrap().as_bytes(),
            Some(&b"x"[..])
        );
        assert_eq!(
            value
                .get(b"info")
                .unwrap()
                .get(b"pieces")
                .unwrap()
                .as_bytes()
                .unwrap()
                .len(),
            20
        );
    }

    #[test]
    fn rejects_malformed_input() {
        for bad in [
            &b"i-0e"[..],
            &b"i01e"[..],
            &b"i1"[..],
            &b"3:ab"[..],
            &b"d1:ai1e1:ai2ee"[..],
            &b"l1:a"[..],
            &b"i1ei2e"[..],
            &b"d1:ai1e"[..],
            &b"01:a"[..],
        ] {
            assert!(
                parse(bad).is_err(),
                "должно быть отклонено: {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn handles_negative_and_empty_containers() {
        assert_eq!(parse(b"i-42e").unwrap().as_int(), Some(-42));
        assert_eq!(parse(b"le").unwrap().as_list().unwrap().len(), 0);
        assert_eq!(parse(b"de").unwrap().as_dict().unwrap().len(), 0);
        assert_eq!(parse(b"0:").unwrap().as_bytes(), Some(&b""[..]));
    }
}
