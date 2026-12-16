// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// http://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use crate::utils::push_hex;
use std::{
    collections::BTreeMap,
    fmt::{self, Debug, Display, Formatter},
};

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Line {
    // rva stands for relative virtual address
    pub(crate) rva: u32,
    // line length in the binary
    // this data isn't in the pdb so we need to infer it before dumping
    pub(crate) len: u32,
    // line number
    pub(crate) num: u32,
    // file identifier where this line is
    pub(crate) file_id: u32,
}

impl Debug for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Line {{ rva: {:x}, len: {:x}, line: {}, file_id: {} }}",
            self.rva, self.len, self.num, self.file_id
        )
    }
}

/// Represents an inlined function call.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct InlineSite {
    /// The identifier of the function name, as an index into InlineOrigins.
    pub(crate) inline_origin_id: u32,
    /// The call depth of this call. Calls from the outer function have
    /// depth 0, calls inside an inline function of depth N have depth N + 1.
    pub(crate) call_depth: u32,
    /// The line number of the call in the parent function.
    pub(crate) call_line_number: u32,
    /// The filename of the call in the parent function.
    pub(crate) call_file_id: u32,
}

impl Debug for InlineSite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "InlineSite {{ inline_origin_id: {}, call_depth: {}, call_line_number: {}, call_file_id: {} }}",
            self.inline_origin_id, self.call_depth, self.call_line_number, self.call_file_id
        )
    }
}

/// Represents a contiguous slice of instructions (i.e. an rva range)
/// for an inlined function call.
#[derive(Clone, Default)]
pub(crate) struct InlineAddressRange {
    /// rva stands for relative virtual address
    pub(crate) rva: u32,
    /// Length in bytes
    pub(crate) len: u32,
}

impl Debug for InlineAddressRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "InlineAddressRange {{ rva: {:x}, len: {:x} }}",
            self.rva, self.len
        )
    }
}

/// Information about the instructions of a single function in the binary.
///
/// This information allows mapping an instruction address to information about the
/// source code which generated this instruction, specifically to the source
/// file and line number, and to the inline stack at each address (with file + line
/// at each level of inlining).
// TODO: Consider renaming this struct to FunctionDebugInfo
#[derive(Clone, Debug, Default)]
pub struct Lines {
    /// The line records.
    ///
    /// If inline information is available, then the line records carry the file/line
    /// at the inline "leaf", i.e. at the deepest level of the inline stack at that
    /// location.
    ///
    /// If no inline information is available, then the line records are about the
    /// outermost level (i.e. they describe locations in the outer function).
    pub(crate) lines: Vec<Line>,
    /// The inline records, if available.
    pub(crate) inlines: BTreeMap<InlineSite, Vec<InlineAddressRange>>,
    // Each time we insert a new line we check
    // that its rva is greater than the previous one.
    // If are_lines_sorted is false before finalizing data, we'll sort them.
    pub(crate) are_lines_sorted: bool,
    /// The rva of the most-recently-added line record, for sortedness detection.
    pub(crate) last_line_rva: u32,
}

fn write_inline_record(site: &InlineSite, ranges: &[InlineAddressRange], out: &mut Vec<u8>) {
    // INLINE <inline_nest_level> <call_site_line> <call_site_file_id> <origin_id> [<address> <size>]+
    let mut buf = itoa::Buffer::new();
    out.extend_from_slice(b"INLINE ");
    out.extend_from_slice(buf.format(site.call_depth).as_bytes());
    out.push(b' ');
    out.extend_from_slice(buf.format(site.call_line_number).as_bytes());
    out.push(b' ');
    out.extend_from_slice(buf.format(site.call_file_id).as_bytes());
    out.push(b' ');
    out.extend_from_slice(buf.format(site.inline_origin_id).as_bytes());
    for range in ranges {
        out.push(b' ');
        push_hex(out, range.rva);
        out.push(b' ');
        push_hex(out, range.len);
    }
    out.push(b'\n');
}

fn write_line_record(line: &Line, out: &mut Vec<u8>) {
    let mut buf = itoa::Buffer::new();
    push_hex(out, line.rva);
    out.push(b' ');
    push_hex(out, line.len);
    out.push(b' ');
    out.extend_from_slice(buf.format(line.num).as_bytes());
    out.push(b' ');
    out.extend_from_slice(buf.format(line.file_id).as_bytes());
    out.push(b'\n');
}

impl Lines {
    /// Appends the Breakpad `INLINE` and line records to `out`.
    pub(crate) fn write_to(&self, out: &mut Vec<u8>) {
        // Write out all inline records first, and then all line records.

        // Sort the inlines by the first range's rva and by call depth.
        let mut inlines: Vec<(&_, &_)> = self.inlines.iter().collect();
        inlines.sort_by_key(|(site, ranges)| {
            (
                ranges
                    .first()
                    .expect("an inline has at least one range")
                    .rva,
                site.call_depth,
            )
        });
        for (site, ranges) in inlines {
            write_inline_record(site, ranges, out);
        }

        // Write out the line records.
        for line in &self.lines {
            write_line_record(line, out);
        }
    }
}

impl Display for Lines {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        let mut out = Vec::new();
        self.write_to(&mut out);
        // Only ASCII and the already valid UTF-8 strings are written.
        f.write_str(std::str::from_utf8(&out).map_err(|_| fmt::Error)?)
    }
}

impl Lines {
    pub(crate) fn new() -> Self {
        Self {
            lines: Vec::new(),
            inlines: BTreeMap::new(),
            are_lines_sorted: true,
            last_line_rva: 0,
        }
    }

    pub(crate) fn add_line(&mut self, rva: u32, num: u32, file_id: u32) {
        self.lines.push(Line {
            rva,
            num,
            len: 0,
            file_id,
        });

        // There are no guarantee that the rva are sorted
        // So we check each time we push an element and we'll sort if it's required
        self.are_lines_sorted = self.are_lines_sorted && self.last_line_rva <= rva;
        self.last_line_rva = rva;
    }

    pub(crate) fn add_inline(&mut self, site: InlineSite, address_range: InlineAddressRange) {
        self.inlines
            .entry(site)
            .or_insert_with(|| Vec::with_capacity(1))
            .push(address_range);
    }

    pub fn finalize(&mut self, sym_rva: u32, sym_len: u32) {
        self.ensure_order();
        self.compute_len(sym_rva, sym_len);
    }

    fn compute_len(&mut self, sym_rva: u32, sym_len: u32) {
        // The length (in the binary) of the line is not in the pdb but we can infer it
        // based on the rva of the next line. For the last line, we can infer it because
        // we know the length of the function symbol, and we are only concerned with the
        // line records of a single function here:
        //
        // RVA     LINE NUMBER
        // 0x0001  10  <= the size of line 10 is 0x000B - 0x0001
        // 0x000B  11
        // ...
        // 0x002A  15 <= the size of line 15 is (0x0001 + sym length) - 0x002A

        if self.lines.is_empty() {
            return;
        }

        assert!(
            self.are_lines_sorted,
            "Call ensure_order() before calling compute_len()"
        );

        let lens: Vec<u32> = self.lines.windows(2).map(|w| w[1].rva - w[0].rva).collect();

        let (last, lines) = self.lines.split_last_mut().expect("the lines aren't empty");

        lines
            .iter_mut()
            .zip(lens.iter())
            .for_each(|(line, len)| line.len = *len);

        if let Some(function_end_rva) = sym_rva.checked_add(sym_len) {
            if last.rva < function_end_rva {
                last.len = function_end_rva - last.rva;
            }
        }
    }

    /// Makes sure that `self.lines` and `self.inlines` are sorted.
    ///
    /// Must be called before invoking the `Display` implementation and
    /// before calling `compute_len`.
    fn ensure_order(&mut self) {
        if !self.are_lines_sorted {
            // Sort the lines.
            self.lines.sort_by_key(|x| x.rva);
            self.are_lines_sorted = true;
        }

        // Sort the address ranges of each inline site and merge adjacent ranges.
        for ranges in self.inlines.values_mut() {
            ranges.sort_by_key(|range| range.rva);
            ranges.dedup_by(|next, current| {
                if current.rva.checked_add(current.len) == Some(next.rva) {
                    current.len += next.len;
                    true
                } else {
                    false
                }
            });
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    /// Test for https://github.com/mozilla/dump_syms/issues/527
    #[test]
    fn no_overflow_when_lines_spill_out_of_function() {
        let function_sym_len = 0x9;
        let mut lines = Lines::new();
        lines.add_line(0x10, 100, 0);
        lines.add_line(0x18, 102, 0);
        lines.add_line(0x14, 101, 0);
        lines.add_line(0x1c, 103, 0);
        lines.finalize(0x10, function_sym_len); // function ends at 0x19

        assert_eq!(
            lines.lines,
            vec![
                Line {
                    rva: 0x10,
                    len: 0x4,
                    num: 100,
                    file_id: 0
                },
                Line {
                    rva: 0x14,
                    len: 0x4,
                    num: 101,
                    file_id: 0
                },
                Line {
                    rva: 0x18,
                    len: 0x4, // This len is questionable (we could also limit it to 0x1, i.e. 0x19 - 0x18), but it doesn't really matter
                    num: 102,
                    file_id: 0
                },
                Line {
                    rva: 0x1c,
                    len: 0, // 0x1c > 0x19, so we don't compute a len for this last line record.
                    num: 103,
                    file_id: 0
                },
            ]
        );
    }
}
