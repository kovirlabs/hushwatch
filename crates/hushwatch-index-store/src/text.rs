//! Word splitting for `text` fields: Unicode word boundaries (UAX #29) and
//! lower case, which is what OpenSearch's `standard` analyzer does.

use tantivy::tokenizer::{Token, TokenStream, Tokenizer};
use unicode_segmentation::UnicodeSegmentation;

/// Longest word kept whole; longer ones are cut in pieces of this size.
const MAX_WORD: usize = 255;

/// The words of `s`, lower case.
pub fn words(s: &str) -> Vec<String> {
    words_at(s).into_iter().map(|(_, _, w)| w).collect()
}

/// The words of `s` with their byte ranges.
pub fn words_at(s: &str) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    for (at, w) in s.unicode_word_indices() {
        // A lone underscore run counts as a word character but not a word.
        if !w.chars().any(char::is_alphanumeric) {
            continue;
        }
        if w.len() <= MAX_WORD {
            out.push((at, at + w.len(), w.to_lowercase()));
            continue;
        }
        let (mut start, mut n) = (0, 0);
        for (i, _) in w.char_indices().chain([(w.len(), ' ')]) {
            if n == MAX_WORD || i == w.len() {
                out.push((at + start, at + i, w[start..i].to_lowercase()));
                (start, n) = (i, 0);
            }
            n += 1;
        }
    }
    out
}

/// The same splitting as a Tantivy tokenizer.
#[derive(Clone, Default)]
pub struct Words;

pub struct WordStream {
    words: std::vec::IntoIter<(usize, usize, String)>,
    token: Token,
}

impl Tokenizer for Words {
    type TokenStream<'a> = WordStream;
    fn token_stream<'a>(&'a mut self, text: &'a str) -> WordStream {
        WordStream {
            words: words_at(text).into_iter(),
            token: Token::default(),
        }
    }
}

impl TokenStream for WordStream {
    fn advance(&mut self) -> bool {
        let Some((from, to, text)) = self.words.next() else {
            return false;
        };
        self.token.position = self.token.position.wrapping_add(1);
        self.token.offset_from = from;
        self.token.offset_to = to;
        self.token.text = text;
        true
    }
    fn token(&self) -> &Token {
        &self.token
    }
    fn token_mut(&mut self) -> &mut Token {
        &mut self.token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Expected values come from a stock indexer's `_analyze`.
    #[test]
    fn same_words_as_the_standard_analyzer() {
        for (s, want) in [
            (
                "a:b user:12 12:30 aa:bb:cc:dd",
                "a:b|user|12|12|30|aa:bb:cc:dd",
            ),
            (
                "192.168.1.1 example.com don't x_y a.1 1.a 3,4 a,b v1.2.3 a@b.com",
                "192.168.1.1|example.com|don't|x_y|a|1|1|a|3,4|a|b|v1.2.3|a|b.com",
            ),
            ("/var/log/x.log key=val A-B", "var|log|x.log|key|val|a|b"),
            (
                "sshd[123]: port 22 _x_ x__y .5 1. 1;2 f.g.h 'q'",
                "sshd|123|port|22|_x_|x__y|5|1|1;2|f.g.h|q",
            ),
            (
                "été 日本語 テスト 10.0.0.1:514 1'2",
                "été|日|本|語|テスト|10.0.0.1|514|1'2",
            ),
        ] {
            assert_eq!(words(s).join("|"), want);
        }
    }

    #[test]
    fn long_words_are_cut() {
        let w = words(&"x".repeat(600));
        assert_eq!(
            w.iter().map(String::len).collect::<Vec<_>>(),
            [255, 255, 90]
        );
    }
}
