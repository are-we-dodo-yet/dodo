// Copyright 2018-2026 the Deno authors. MIT license.

use crate::tsc::Diagnostic;
use crate::tsc::DiagnosticCategory;
use crate::tsc::Position;

fn flatten_message(d: &tsrs_ast::Diagnostic, level: usize, out: &mut String) {
  if level > 0 {
    out.push('\n');
    out.push_str(&"  ".repeat(level));
  }
  out.push_str(&d.localize());
  for next in d.message_chain() {
    flatten_message(next, level + 1, out);
  }
}

pub fn convert_diagnostic(
  d: &tsrs_ast::Diagnostic,
  file_name_for_path: &dyn Fn(&str) -> String,
) -> Diagnostic {
  let mut message_text = String::new();
  flatten_message(d, 0, &mut message_text);
  let mut file_name = None;
  let mut start = None;
  let mut end = None;
  let mut source_line = None;
  if let Some(file) = d.file() {
    let text = file.text();
    let len = text.len() as u32;
    let pos = d.pos().unwrap_or(0).min(len);
    let end_pos = d.end().unwrap_or(pos).min(len).max(pos);
    let (start_line, start_char) =
      tsrs_scanner::get_ecma_line_and_utf16_character_of_position(&*file, pos);
    let (end_line, end_char) =
      tsrs_scanner::get_ecma_line_and_utf16_character_of_position(
        &*file, end_pos,
      );
    let line_map = file.ecma_line_map();
    if let Some(&line_start) = line_map.get(start_line) {
      let line_end = line_map
        .get(start_line + 1)
        .map_or(text.len(), |&next| next as usize);
      source_line = Some(
        text[line_start as usize..line_end]
          .trim_end_matches(['\n', '\r'])
          .to_string(),
      );
    }
    file_name = Some(file_name_for_path(file.file_name()));
    start = Some(Position {
      line: start_line as u64,
      character: start_char as u64,
    });
    end = Some(Position {
      line: end_line as u64,
      character: end_char as u64,
    });
  }
  let related_information = d
    .related_information()
    .iter()
    .map(|related| convert_diagnostic(related, file_name_for_path))
    .collect::<Vec<_>>();
  Diagnostic {
    category: match d.category() {
      tsrs_diagnostics::Category::Warning => DiagnosticCategory::Warning,
      tsrs_diagnostics::Category::Error => DiagnosticCategory::Error,
      tsrs_diagnostics::Category::Suggestion => DiagnosticCategory::Suggestion,
      tsrs_diagnostics::Category::Message => DiagnosticCategory::Message,
    },
    code: d.code().max(0) as u64,
    start,
    end,
    original_source_start: None,
    message_text: Some(message_text),
    message_chain: None,
    source: None,
    source_line,
    file_name,
    related_information: (!related_information.is_empty())
      .then_some(related_information),
    reports_deprecated: None,
    reports_unnecessary: None,
    other: Default::default(),
    missing_specifier: None,
  }
}
