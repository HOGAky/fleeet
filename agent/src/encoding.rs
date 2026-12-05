pub fn decode_cp866(bytes: &[u8]) -> String {
    let (text, _, _) = encoding_rs::IBM866.decode(bytes);
    text.into_owned()
}

pub fn decode_console_output(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    decode_cp866(bytes)
}

/// Инкрементальный декодер вывода консоли. Без сохранения состояния между чанками
/// многобайтовый UTF-8-символ, разрезанный на границе read(), делал оба куска
/// невалидным UTF-8, и они ошибочно декодировались как CP866 — русский текст портился.
///
/// Эвристика: если данные — валидный UTF-8 с точностью до незавершённого символа
/// в конце, хвост сохраняется до следующего чанка. CP866-текст почти всегда содержит
/// байты 0x80–0xBF без lead-byte, то есть жёстко невалиден как UTF-8, и декодируется
/// как CP866 сразу. В худшем случае один байт задерживается на один чанк.
#[derive(Default)]
pub struct ConsoleDecoder {
    pending: Vec<u8>,
}

impl ConsoleDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn decode(&mut self, bytes: &[u8]) -> String {
        if self.pending.is_empty() {
            // Быстрый путь без выделения памяти под склейку.
            if let Ok(text) = std::str::from_utf8(bytes) {
                return text.to_string();
            }
        }
        let mut data = std::mem::take(&mut self.pending);
        data.extend_from_slice(bytes);
        match std::str::from_utf8(&data) {
            Ok(text) => text.to_string(),
            Err(error) => {
                let valid_up_to = error.valid_up_to();
                if error.error_len().is_none() && valid_up_to > 0 {
                    // Поток валиден как UTF-8, но последний символ разорван чанком.
                    self.pending = data[valid_up_to..].to_vec();
                    // valid_up_to > 0, поэтому срез гарантированно валиден.
                    return String::from_utf8_lossy(&data[..valid_up_to]).into_owned();
                }
                if error.error_len().is_none() && valid_up_to == 0 && data.len() <= 3 {
                    // Весь чанк — префикс многобайтового символа (или байты CP866,
                    // похожие на него). Ждём следующий чанк: если это CP866,
                    // комбинация станет жёстко невалидной и уйдёт в CP866-декодер.
                    self.pending = data;
                    return String::new();
                }
                decode_cp866(&data)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_cp866_russian_text() {
        let bytes = [
            0x8d_u8, 0xa5, 0x20, 0xe3, 0xa4, 0xa0, 0xa5, 0xe2, 0xe1, 0xef,
        ];
        assert_eq!(decode_console_output(&bytes), "Не удается");
    }

    #[test]
    fn split_utf8_char_across_chunks_stays_intact() {
        // "привет" в UTF-8: каждая буква — 2 байта. Разрываем посередине первой буквы.
        let text = "привет";
        let bytes = text.as_bytes();
        let mut decoder = ConsoleDecoder::new();
        let mut output = String::new();
        for byte in bytes {
            output.push_str(&decoder.decode(&[*byte]));
        }
        assert_eq!(output, text);
    }

    #[test]
    fn cp866_bytes_do_not_stuck_in_pending() {
        // CP866-текст содержит continuation-байты без lead — жёстко невалидный UTF-8,
        // поэтому должен декодироваться сразу, без задержек в pending.
        let bytes = [
            0x8d_u8, 0xa5, 0x20, 0xe3, 0xa4, 0xa0, 0xa5, 0xe2, 0xe1, 0xef,
        ];
        let mut decoder = ConsoleDecoder::new();
        let output = decoder.decode(&bytes);
        assert_eq!(output, "Не удается");
    }
}
