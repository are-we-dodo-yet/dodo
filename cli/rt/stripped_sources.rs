// Copyright 2018-2026 the Deno authors. MIT license.

use std::cell::UnsafeCell;
use std::sync::Mutex;

use deno_core::FastStaticString;
use deno_core::v8;
use deno_lib::standalone::binary::StrippedSource;
use deno_lib::standalone::binary::StrippedSourcesTable;
use deno_lib::worker::ExternalPointer;

#[repr(transparent)]
struct Slot(UnsafeCell<v8::OneByteConst>);

// SAFETY: a slot is written once, by `SourceSlots::fill` on the thread that
// owns the isolate, before any V8 string referencing it is created.
unsafe impl Sync for Slot {}

pub struct SourceSlots {
  slots: &'static [Slot],
  state: Mutex<SourceSlotsState>,
}

struct SourceSlotsState {
  next: usize,
  entries: Vec<StrippedSource>,
  skipped: Vec<String>,
}

const EMPTY: &[u8] = b"";

impl SourceSlots {
  pub fn for_build(count: usize) -> Self {
    let slots = (0..count)
      .map(|_| {
        Slot(UnsafeCell::new(
          FastStaticString::create_external_onebyte_const(EMPTY),
        ))
      })
      .collect::<Vec<_>>();
    Self {
      slots: Vec::leak(slots),
      state: Mutex::new(SourceSlotsState {
        next: 0,
        entries: Vec::new(),
        skipped: Vec::new(),
      }),
    }
  }

  pub fn for_runtime(table: &StrippedSourcesTable) -> Self {
    let slots = Self::for_build(table.slots as usize);
    let longest = table.entries.iter().map(|e| e.len).max().unwrap_or(0);
    let spaces: &'static [u8] = Vec::leak(vec![b' '; longest as usize]);
    for entry in &table.entries {
      slots.write(entry.slot as usize, &spaces[..entry.len as usize]);
    }
    slots
  }

  pub fn external_pointers(&self) -> Vec<ExternalPointer> {
    self
      .slots
      .iter()
      .map(|slot| ExternalPointer(slot.0.get() as *mut std::ffi::c_void))
      .collect()
  }

  pub fn skip(&self, specifier: &str) {
    self
      .state
      .lock()
      .unwrap()
      .skipped
      .push(specifier.to_string());
  }

  pub fn fill(
    &self,
    specifier: &str,
    source: &'static [u8],
  ) -> Option<FastStaticString> {
    let mut state = self.state.lock().unwrap();
    if !source.is_ascii() || state.next >= self.slots.len() {
      state.skipped.push(specifier.to_string());
      return None;
    }
    let slot = state.next;
    state.next += 1;
    state.entries.push(StrippedSource {
      slot: slot as u32,
      specifier: specifier.to_string(),
      len: source.len() as u32,
    });
    Some(self.write(slot, source))
  }

  pub fn table(&self) -> StrippedSourcesTable {
    let state = self.state.lock().unwrap();
    StrippedSourcesTable {
      slots: self.slots.len() as u32,
      entries: state.entries.clone(),
      skipped: state.skipped.clone(),
    }
  }

  fn write(&self, slot: usize, source: &'static [u8]) -> FastStaticString {
    let slot = &self.slots[slot];
    // SAFETY: the slot is not referenced by any V8 string yet.
    unsafe {
      *slot.0.get() = FastStaticString::create_external_onebyte_const(source);
    }
    // SAFETY: the slot is leaked and never written again.
    FastStaticString::new(unsafe { &*slot.0.get() })
  }
}
