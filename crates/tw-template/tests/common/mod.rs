//! Shared by the test files.

use tw_template::{Field, Template, template};
use tw_testgen::message::Message;

pub fn fields(m: &Message) -> Vec<Field<'_>> {
    m.fields.iter().map(|(n, v)| Field::new(n, v)).collect()
}

pub fn of(m: &Message) -> Template {
    template(&m.text, &fields(m))
}
