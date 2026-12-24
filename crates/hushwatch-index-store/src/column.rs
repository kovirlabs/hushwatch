//! Reads one field's values for a list of documents, for sorting and
//! aggregating.

use crate::error::{Error, Result};
use crate::mapping::{FieldDef, Kind};
use tantivy::SegmentReader;
use tantivy::columnar::{Column, DynamicColumn, StrColumn};

pub enum Col {
    None,
    Str(StrColumn),
    Int(Column<i64>),
    Big(Column<u64>),
    Float(Column<f64>),
}

/// A field that can be aggregated and sorted on; an error that says what to
/// use instead for one that cannot.
pub fn usable(field: &str, d: &FieldDef) -> Result<()> {
    if d.kind == Kind::Text {
        return Err(Error::illegal(format!(
            "Text fields are not optimised for operations that require per-document field data like aggregations and sorting, so these operations are disabled by default. Please use a keyword field instead. Alternatively, set fielddata=true on [{field}] in order to load field data by uninverting the inverted index. Note that this can use significant memory."
        )));
    }
    if !d.aggregatable {
        return Err(Error::illegal(format!(
            "Can't load fielddata on [{field}] because fielddata is unsupported on fields of type [{}] without doc values",
            d.ty
        )));
    }
    Ok(())
}

impl Col {
    /// `suffix` is `@lat` or `@lon` for a point, else empty.
    pub fn open(r: &SegmentReader, path: &str, d: &FieldDef) -> Result<Col> {
        let table = if matches!(d.kind, Kind::Keyword | Kind::Ip) {
            "kw"
        } else {
            "num"
        };
        for h in r
            .fast_fields()
            .dynamic_column_handles(&format!("{table}.{path}"))?
        {
            return Ok(match h.open()? {
                DynamicColumn::Str(c) => Col::Str(c),
                DynamicColumn::I64(c) => Col::Int(c),
                DynamicColumn::U64(c) => Col::Big(c),
                DynamicColumn::F64(c) => Col::Float(c),
                _ => continue,
            });
        }
        Ok(Col::None)
    }

    /// Calls `f` with each value of `doc` as a number; strings give none.
    pub fn numbers(&self, doc: u32, mut f: impl FnMut(f64)) {
        match self {
            Col::Int(c) => c.values_for_doc(doc).for_each(|v| f(v as f64)),
            Col::Big(c) => c.values_for_doc(doc).for_each(|v| f(v as f64)),
            Col::Float(c) => c.values_for_doc(doc).for_each(f),
            Col::None | Col::Str(_) => {}
        }
    }

    /// The same for whole numbers and dates, keeping all 64 bits.
    pub fn ints(&self, doc: u32, mut f: impl FnMut(i64)) {
        match self {
            Col::Int(c) => c.values_for_doc(doc).for_each(f),
            Col::Big(c) => c.values_for_doc(doc).for_each(|v| f(v as i64)),
            Col::Float(c) => c.values_for_doc(doc).for_each(|v| f(v as i64)),
            Col::None | Col::Str(_) => {}
        }
    }

    pub fn has(&self, doc: u32) -> bool {
        match self {
            Col::None => false,
            Col::Str(c) => c.ords().index.has_value(doc),
            Col::Int(c) => c.index.has_value(doc),
            Col::Big(c) => c.index.has_value(doc),
            Col::Float(c) => c.index.has_value(doc),
        }
    }
}
