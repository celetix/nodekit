//! Bounded AML *syntax/policy* inspection, never an AML interpreter.
//!
//! Accepts a deliberately restricted namespace/term grammar. Unknown constructs
//! fail closed. In particular no SystemMemory/DataTable address spaces, dynamic
//! table loading, namespace aliasing, or indirect field declarations are allowed.
//! This does not approve I/O/PCI effects, resource values, or interpreter bugs.
//! Both branches and every method body are inspected, even if unreachable.

use std::{collections::BTreeMap, ops::Range};

use anyhow::{Context, Result, bail, ensure};

const MAX_BYTES: usize = 1024 * 1024;
const MAX_DEPTH: usize = 64;
const MAX_NAMES: usize = 8192;
const MAX_TERMS: usize = 100_000;

type Name = Vec<[u8; 4]>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Data,
    Scope,
    Method(u8),
    Region,
    Mutex,
    Event,
}

#[derive(Clone)]
struct Symbol {
    kind: Kind,
    origin: Option<(usize, usize)>,
    external: bool,
}

struct NamePath {
    absolute: bool,
    parents: usize,
    segments: Name,
}

/// Only integer payloads and Buffer byte lists are eligible for firmware data
/// patches. Opcodes, lengths, names, region-space IDs and method flags are not.
/// Spans are relative to each input AML body (excluding its ACPI header).
pub struct Inspection {
    pub data: Vec<Vec<Range<usize>>>,
    pub methods: usize,
    pub regions: usize,
}

/// Inspect all DSDT/SSDT bodies together so method calls across tables have
/// unambiguous argument counts. This function neither authenticates nor executes
/// the input and must not be used as a stand-alone attestation verdict.
pub fn inspect(tables: &[&[u8]]) -> Result<Inspection> {
    ensure!(
        !tables.is_empty() && tables.len() <= 64,
        "invalid AML table count"
    );
    let size = tables.iter().try_fold(0usize, |size, table| {
        ensure!(!table.is_empty(), "empty AML body");
        size.checked_add(table.len()).context("AML size overflow")
    })?;
    ensure!(size <= MAX_BYTES, "AML input exceeds work limit");
    let mut parser = Parser {
        symbols: BTreeMap::new(),
        first: true,
        terms: 0,
        data: vec![Vec::new(); tables.len()],
    };
    parser.predefined(Vec::new(), Kind::Scope);
    for root in [b"_SB_", b"_GPE", b"_PR_", b"_TZ_", b"_SI_"] {
        parser.predefined(vec![*root], Kind::Scope);
    }
    parser.predefined(vec![*b"_OSI"], Kind::Method(1));
    parser.predefined(vec![*b"_REV"], Kind::Data);
    parser.predefined(vec![*b"_OS_"], Kind::Data);

    // Pass one declares methods without parsing their bodies. Top-level method
    // calls are intentionally unsupported, avoiding speculative arity guesses.
    // Pass two rechecks declarations and parses bodies with the complete map.
    for first in [true, false] {
        parser.first = first;
        parser.terms = 0;
        for (table, bytes) in tables.iter().enumerate() {
            let mut cursor = Cursor::new(bytes);
            parser.list(&mut cursor, &[], table, false, 0, 0)?;
            ensure!(cursor.pos == bytes.len(), "trailing AML bytes");
        }
    }
    ensure!(
        parser.symbols.values().all(|symbol| !symbol.external),
        "unresolved external AML declaration"
    );
    for spans in &mut parser.data {
        spans.sort_by_key(|span| span.start);
        ensure!(
            spans.windows(2).all(|pair| pair[0].end <= pair[1].start),
            "overlapping AML data spans"
        );
    }
    Ok(Inspection {
        methods: parser
            .symbols
            .values()
            .filter(|s| matches!(s.kind, Kind::Method(_)) && s.origin.is_some())
            .count(),
        regions: parser
            .symbols
            .values()
            .filter(|s| s.kind == Kind::Region)
            .count(),
        data: parser.data,
    })
}

struct Parser {
    symbols: BTreeMap<Name, Symbol>,
    first: bool,
    terms: usize,
    data: Vec<Vec<Range<usize>>>,
}

impl Parser {
    fn predefined(&mut self, name: Name, kind: Kind) {
        self.symbols.insert(
            name,
            Symbol {
                kind,
                origin: None,
                external: false,
            },
        );
    }

    fn step(&mut self, depth: usize) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, "AML nesting exceeds work limit");
        self.terms += 1;
        ensure!(self.terms <= MAX_TERMS, "AML term count exceeds work limit");
        Ok(())
    }

    fn declare(
        &mut self,
        name: Name,
        kind: Kind,
        table: usize,
        at: usize,
        external: bool,
    ) -> Result<()> {
        ensure!(!name.is_empty(), "empty AML declaration name");
        let origin = Some((table, at));
        if let Some(old) = self.symbols.get_mut(&name) {
            ensure!(old.kind == kind, "conflicting AML namespace types");
            if external {
                return Ok(());
            }
            if old.external {
                old.origin = origin;
                old.external = false;
            } else {
                ensure!(
                    old.origin == origin,
                    "duplicate or predefined AML declaration"
                );
            }
        } else {
            ensure!(
                self.symbols.len() < MAX_NAMES,
                "AML namespace exceeds work limit"
            );
            self.symbols.insert(
                name,
                Symbol {
                    kind,
                    origin,
                    external,
                },
            );
        }
        Ok(())
    }

    fn resolve(&self, path: &NamePath, scope: &[[u8; 4]]) -> Result<Option<(Name, Kind)>> {
        let name = path.bind(scope)?;
        if let Some(symbol) = self.symbols.get(&name) {
            return Ok(Some((name, symbol.kind)));
        }
        // ACPI namespace upward search is for an unprefixed single NameSeg.
        if !path.absolute && path.parents == 0 && path.segments.len() == 1 {
            for end in (0..scope.len()).rev() {
                let mut candidate = scope[..end].to_vec();
                candidate.extend_from_slice(&path.segments);
                if let Some(symbol) = self.symbols.get(&candidate) {
                    return Ok(Some((candidate, symbol.kind)));
                }
            }
        }
        Ok(None)
    }

    fn reference(&self, path: &NamePath, scope: &[[u8; 4]]) -> Result<Option<Kind>> {
        let resolved = self.resolve(path, scope)?;
        ensure!(self.first || resolved.is_some(), "unresolved AML name");
        Ok(resolved.map(|(_, kind)| kind))
    }

    fn span(&mut self, table: usize, range: Range<usize>) {
        if !self.first && !range.is_empty() {
            self.data[table].push(range);
        }
    }

    fn list(
        &mut self,
        c: &mut Cursor<'_>,
        scope: &[[u8; 4]],
        table: usize,
        method: bool,
        loops: usize,
        depth: usize,
    ) -> Result<()> {
        ensure!(depth <= MAX_DEPTH, "AML nesting exceeds work limit");
        let mut after_if = false;
        while c.pos < c.end {
            self.step(depth)?;
            let at = c.pos;
            let op = c.byte()?;
            let was_if = after_if;
            after_if = false;
            match op {
                0x06 => bail!("AML Alias is outside the supported policy grammar"),
                0x08 => {
                    let name = c.name()?.bind(scope)?;
                    self.declare(name, Kind::Data, table, at, false)?;
                    self.data_object(c, scope, table, method, depth + 1)?;
                }
                0x10 => {
                    let mut body = c.package()?;
                    let path = body.name()?;
                    let name = self
                        .resolve(&path, scope)?
                        .map_or(path.bind(scope)?, |(name, _)| name);
                    // Predefined and external scopes are permitted; arbitrary
                    // scope retyping/redefinition is not.
                    ensure!(
                        self.first
                            || self
                                .symbols
                                .get(&name)
                                .is_some_and(|s| matches!(s.kind, Kind::Scope)),
                        "unknown or non-container AML Scope"
                    );
                    self.list(&mut body, &name, table, method, loops, depth + 1)?;
                }
                0x14 => {
                    ensure!(!method, "nested AML Method is unsupported");
                    let mut body = c.package()?;
                    let name = body.name()?.bind(scope)?;
                    let flags = body.byte()?;
                    let argc = flags & 7;
                    self.declare(name.clone(), Kind::Method(argc), table, at, false)?;
                    if !self.first {
                        self.list(&mut body, &name, table, true, 0, depth + 1)?;
                    }
                }
                0x15 => {
                    ensure!(!method, "dynamic AML External is unsupported");
                    let name = c.name()?.bind(scope)?;
                    let kind = c.byte()?;
                    let args = c.byte()?;
                    ensure!(args <= 7, "invalid external AML argument count");
                    let kind = match kind {
                        1..=5 | 14 => Kind::Data,
                        6 | 11..=13 => Kind::Scope,
                        7 => Kind::Event,
                        8 => Kind::Method(args),
                        9 => Kind::Mutex,
                        10 => Kind::Region,
                        _ => bail!("unsupported external AML object type"),
                    };
                    self.declare(name, kind, table, at, true)?;
                }
                0xa0..=0xa2 => {
                    ensure!(op != 0xa1 || was_if, "AML Else without If");
                    let mut body = c.package()?;
                    if op != 0xa1 {
                        self.arg(&mut body, scope, table, method, depth + 1)?;
                    }
                    self.list(
                        &mut body,
                        scope,
                        table,
                        method,
                        loops + usize::from(op == 0xa2),
                        depth + 1,
                    )?;
                    after_if = op == 0xa0;
                }
                0xa3 => {}
                0xa4 => {
                    ensure!(method, "AML Return outside method");
                    self.arg(c, scope, table, method, depth + 1)?;
                }
                0x9f | 0xa5 => ensure!(loops != 0, "AML loop control outside loop"),
                0x5b => self.namespace_term(c, scope, table, method, loops, depth)?,
                _ => {
                    c.pos = at;
                    self.expression(c, scope, table, method, depth + 1)?;
                }
            }
        }
        ensure!(c.pos == c.end, "AML term exceeds package");
        Ok(())
    }

    fn namespace_term(
        &mut self,
        c: &mut Cursor<'_>,
        scope: &[[u8; 4]],
        table: usize,
        method: bool,
        loops: usize,
        depth: usize,
    ) -> Result<()> {
        let at = c.pos - 1; // The list consumed the extended-opcode prefix.
        let ext = c.byte()?;
        match ext {
            0x01 | 0x02 => {
                let name = c.name()?.bind(scope)?;
                let kind = if ext == 1 {
                    ensure!(c.byte()? <= 15, "invalid AML mutex flags");
                    Kind::Mutex
                } else {
                    Kind::Event
                };
                self.declare(name, kind, table, at, false)?;
            }
            0x80 => {
                let name = c.name()?.bind(scope)?;
                let space = c.byte()?;
                ensure!(
                    matches!(space, 1 | 2),
                    "forbidden AML address space (only SystemIO/PCI_Config supported)"
                );
                self.arg(c, scope, table, method, depth + 1)?;
                self.arg(c, scope, table, method, depth + 1)?;
                self.declare(name, Kind::Region, table, at, false)?;
            }
            0x81 => self.field(c, scope, table, depth + 1)?,
            0x82..=0x85 => {
                ensure!(!method, "dynamic AML container declaration is unsupported");
                let mut body = c.package()?;
                let name = body.name()?.bind(scope)?;
                self.declare(name.clone(), Kind::Scope, table, at, false)?;
                match ext {
                    0x83 => {
                        body.take(6)?;
                    }
                    0x84 => {
                        body.take(3)?;
                    }
                    _ => {}
                }
                self.list(&mut body, &name, table, false, loops, depth + 1)?;
            }
            0x86 | 0x87 => {
                bail!("AML IndexField/BankField is outside the supported policy grammar")
            }
            0x1f | 0x20 | 0x2a | 0x88 => bail!("forbidden AML table operation"),
            _ => {
                c.pos = at;
                self.expression(c, scope, table, method, depth + 1)?;
            }
        }
        Ok(())
    }

    fn field(
        &mut self,
        c: &mut Cursor<'_>,
        scope: &[[u8; 4]],
        table: usize,
        depth: usize,
    ) -> Result<()> {
        let mut body = c.package()?;
        let region = body.name()?;
        let kind = self.reference(&region, scope)?;
        ensure!(
            self.first || kind == Some(Kind::Region),
            "AML Field does not refer to a supported region"
        );
        let flags = body.byte()?;
        ensure!(
            flags & 0x80 == 0 && flags & 15 <= 4 && (flags >> 5) & 3 <= 2,
            "unsupported AML field flags"
        );
        let mut bits = 0usize;
        while body.pos < body.end {
            self.step(depth)?;
            let at = body.pos;
            match body.peek()? {
                0 => {
                    body.byte()?;
                    bits = bits
                        .checked_add(body.length()?)
                        .context("AML field bit offset overflow")?;
                }
                1 => {
                    body.byte()?;
                    ensure!(body.byte()? <= 4, "unsupported AML field access type");
                    ensure!(body.byte()? == 0, "unsupported AML field access attribute");
                }
                2 | 3 => bail!("AML connected/extended field access is unsupported"),
                _ => {
                    let mut name = scope.to_vec();
                    name.push(body.segment()?);
                    bits = bits
                        .checked_add(body.length()?)
                        .context("AML field bit offset overflow")?;
                    self.declare(name, Kind::Data, table, at, false)?;
                }
            }
            ensure!(
                bits <= 128 * 1024 * 1024,
                "AML field size exceeds policy bound"
            );
        }
        Ok(())
    }

    fn data_object(
        &mut self,
        c: &mut Cursor<'_>,
        scope: &[[u8; 4]],
        table: usize,
        method: bool,
        depth: usize,
    ) -> Result<()> {
        if name_start(c.peek()?) {
            let path = c.name()?;
            ensure!(
                !matches!(self.reference(&path, scope)?, Some(Kind::Method(_))),
                "method reference in AML data initializer is unsupported"
            );
            return Ok(());
        }
        ensure!(
            matches!(c.peek()?, 0 | 1 | 0xff | 0x0a..=0x0e | 0x11..=0x13),
            "unsupported AML data initializer"
        );
        self.arg(c, scope, table, method, depth)
    }

    fn arg(
        &mut self,
        c: &mut Cursor<'_>,
        scope: &[[u8; 4]],
        table: usize,
        method: bool,
        depth: usize,
    ) -> Result<()> {
        self.step(depth)?;
        let op = c.peek()?;
        // Type1 statements are TermObjects, not TermArgs. Do not accept them
        // where firmware/kernel parsers expect a value and could disagree about
        // operand boundaries. Store and arithmetic Type2 operations stay valid.
        ensure!(
            !(matches!(op, 0x86 | 0x8a..=0x8d | 0x8f)
                || op == 0x5b
                    && matches!(
                        c.bytes.get(c.pos + 1).copied(),
                        Some(0x13 | 0x21 | 0x22 | 0x24 | 0x26 | 0x27)
                    )),
            "AML statement used as a value"
        );
        match op {
            0 | 1 | 0xff => {
                c.byte()?;
            }
            0x0a | 0x0b | 0x0c | 0x0e => {
                c.byte()?;
                let size = match op {
                    0x0a => 1,
                    0x0b => 2,
                    0x0c => 4,
                    _ => 8,
                };
                let start = c.pos;
                c.take(size)?;
                self.span(table, start..c.pos);
            }
            0x0d => {
                c.byte()?;
                let start = c.pos;
                while c.byte()? != 0 {
                    ensure!(c.pos - start <= 4096, "AML string exceeds work limit");
                    ensure!(c.bytes[c.pos - 1].is_ascii(), "non-ASCII AML string");
                }
            }
            0x11 => {
                c.byte()?;
                let mut body = c.package()?;
                self.arg(&mut body, scope, table, method, depth + 1)?;
                // ByteList is data, not a TermList. Load is forbidden, so it
                // cannot legitimately become an AML definition block later.
                self.span(table, body.pos..body.end);
            }
            0x12 | 0x13 => {
                c.byte()?;
                let mut body = c.package()?;
                let maximum = if op == 0x12 {
                    Some(usize::from(body.byte()?))
                } else {
                    self.arg(&mut body, scope, table, method, depth + 1)?;
                    None
                };
                let mut count = 0;
                while body.pos < body.end {
                    self.data_object(&mut body, scope, table, method, depth + 1)?;
                    count += 1;
                    ensure!(
                        maximum.is_none_or(|max| count <= max),
                        "too many AML package initializers"
                    );
                }
            }
            0x60..=0x6e => {
                ensure!(method, "AML local/argument outside method");
                c.byte()?;
            }
            b if name_start(b) => self.name_arg(c, scope, table, method, depth + 1)?,
            _ => self.expression(c, scope, table, method, depth + 1)?,
        }
        Ok(())
    }

    fn name_arg(
        &mut self,
        c: &mut Cursor<'_>,
        scope: &[[u8; 4]],
        table: usize,
        method: bool,
        depth: usize,
    ) -> Result<()> {
        let path = c.name()?;
        if let Some(Kind::Method(args)) = self.reference(&path, scope)? {
            ensure!(method, "top-level AML method invocation is unsupported");
            for _ in 0..args {
                self.arg(c, scope, table, method, depth + 1)?;
            }
        }
        Ok(())
    }

    fn target(
        &mut self,
        c: &mut Cursor<'_>,
        scope: &[[u8; 4]],
        table: usize,
        method: bool,
        depth: usize,
        nullable: bool,
    ) -> Result<()> {
        self.step(depth)?;
        match c.peek()? {
            0 if nullable => {
                c.byte()?;
            }
            0x60..=0x6e => {
                ensure!(method, "AML local/argument outside method");
                c.byte()?;
            }
            0x5b if c.bytes.get(c.pos + 1) == Some(&0x31) => {
                c.take(2)?;
            }
            0x83 | 0x88 => self.expression(c, scope, table, method, depth + 1)?,
            b if name_start(b) => {
                let path = c.name()?;
                let kind = self.reference(&path, scope)?;
                ensure!(
                    !matches!(kind, Some(Kind::Method(_) | Kind::Scope | Kind::Region)),
                    "unsupported AML reference target"
                );
            }
            _ => bail!("invalid AML target"),
        }
        Ok(())
    }

    fn expression(
        &mut self,
        c: &mut Cursor<'_>,
        scope: &[[u8; 4]],
        table: usize,
        method: bool,
        depth: usize,
    ) -> Result<()> {
        self.step(depth)?;
        let at = c.pos;
        let op = c.byte()?;
        if name_start(op) {
            c.pos = at;
            let path = c.name()?;
            let kind = self.reference(&path, scope)?;
            let Some(Kind::Method(args)) = kind else {
                bail!("non-method AML expression statement")
            };
            ensure!(method, "top-level AML method invocation is unsupported");
            for _ in 0..args {
                self.arg(c, scope, table, method, depth + 1)?;
            }
            return Ok(());
        }
        match op {
            0x70 => {
                self.arg(c, scope, table, method, depth + 1)?;
                self.target(c, scope, table, method, depth + 1, false)?;
            }
            0x71 | 0x75 | 0x76 | 0x87 | 0x8e => {
                self.target(c, scope, table, method, depth + 1, false)?;
            }
            0x72..=0x74 | 0x77 | 0x79..=0x7f | 0x84 | 0x85 | 0x88 | 0x9c => {
                self.args(c, scope, table, method, depth, 2)?;
                self.target(c, scope, table, method, depth + 1, true)?;
            }
            0x78 => {
                self.args(c, scope, table, method, depth, 2)?;
                self.target(c, scope, table, method, depth + 1, true)?;
                self.target(c, scope, table, method, depth + 1, true)?;
            }
            0x80..=0x82 | 0x96..=0x99 => {
                self.arg(c, scope, table, method, depth + 1)?;
                self.target(c, scope, table, method, depth + 1, true)?;
            }
            0x83 | 0x92 => self.arg(c, scope, table, method, depth + 1)?,
            0x86 => {
                // Notify accepts Device/Processor/Thermal nodes, unlike Store.
                let path = c.name()?;
                let kind = self.reference(&path, scope)?;
                ensure!(
                    self.first || kind == Some(Kind::Scope),
                    "unsupported AML Notify target"
                );
                self.arg(c, scope, table, method, depth + 1)?;
            }
            0x89 => {
                self.arg(c, scope, table, method, depth + 1)?;
                for _ in 0..2 {
                    ensure!(c.byte()? <= 5, "invalid AML Match operator");
                    self.arg(c, scope, table, method, depth + 1)?;
                }
                self.arg(c, scope, table, method, depth + 1)?;
            }
            0x8a..=0x8d | 0x8f => {
                self.args(c, scope, table, method, depth, 2)?;
                let name = c.name()?.bind(scope)?;
                self.declare(name, Kind::Data, table, at, false)?;
            }
            0x90 | 0x91 | 0x93..=0x95 => self.args(c, scope, table, method, depth, 2)?,
            0x9e => {
                self.args(c, scope, table, method, depth, 3)?;
                self.target(c, scope, table, method, depth + 1, true)?;
            }
            0x5b => self.extended(c, scope, table, method, depth + 1, at)?,
            _ => bail!("unsupported AML opcode {op:#04x} at {at:#x}"),
        }
        Ok(())
    }

    fn args(
        &mut self,
        c: &mut Cursor<'_>,
        scope: &[[u8; 4]],
        table: usize,
        method: bool,
        depth: usize,
        count: usize,
    ) -> Result<()> {
        for _ in 0..count {
            self.arg(c, scope, table, method, depth + 1)?;
        }
        Ok(())
    }

    fn extended(
        &mut self,
        c: &mut Cursor<'_>,
        scope: &[[u8; 4]],
        table: usize,
        method: bool,
        depth: usize,
        at: usize,
    ) -> Result<()> {
        match c.byte()? {
            0x1f | 0x20 | 0x2a | 0x88 => bail!("forbidden AML table operation"),
            0x12 => {
                // CondRefOf may test an absent name, but must not hide a method
                // invocation. Its NameString operand never consumes arguments.
                c.name()?;
                self.target(c, scope, table, method, depth + 1, true)?;
            }
            0x13 => {
                self.args(c, scope, table, method, depth, 3)?;
                let name = c.name()?.bind(scope)?;
                self.declare(name, Kind::Data, table, at, false)?;
            }
            0x21 | 0x22 => self.arg(c, scope, table, method, depth + 1)?,
            0x23 => {
                self.target(c, scope, table, method, depth + 1, false)?;
                c.take(2)?;
            }
            0x24 | 0x26 | 0x27 => self.target(c, scope, table, method, depth + 1, false)?,
            0x25 => {
                self.target(c, scope, table, method, depth + 1, false)?;
                self.arg(c, scope, table, method, depth + 1)?;
            }
            0x28 | 0x29 => {
                self.arg(c, scope, table, method, depth + 1)?;
                self.target(c, scope, table, method, depth + 1, true)?;
            }
            0x30 | 0x33 => {}
            ext => bail!("unsupported extended AML opcode {ext:#04x} at {at:#x}"),
        }
        Ok(())
    }
}

impl NamePath {
    fn bind(&self, scope: &[[u8; 4]]) -> Result<Name> {
        let mut name = if self.absolute {
            Vec::new()
        } else {
            ensure!(self.parents <= scope.len(), "AML name escapes root");
            scope[..scope.len() - self.parents].to_vec()
        };
        name.extend_from_slice(&self.segments);
        ensure!(name.len() <= MAX_DEPTH, "AML name exceeds depth bound");
        Ok(name)
    }
}

fn name_start(byte: u8) -> bool {
    matches!(byte, b'\\' | b'^' | b'.' | b'/' | b'_' | b'A'..=b'Z')
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            end: bytes.len(),
        }
    }

    fn peek(&self) -> Result<u8> {
        ensure!(self.pos < self.end, "truncated AML operand");
        Ok(self.bytes[self.pos])
    }

    fn byte(&mut self) -> Result<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Ok(byte)
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(count)
            .context("AML operand size overflow")?;
        ensure!(end <= self.end, "truncated AML operand");
        let result = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(result)
    }

    fn length(&mut self) -> Result<usize> {
        let first = self.byte()?;
        let extra = usize::from(first >> 6);
        if extra == 0 {
            return Ok(usize::from(first & 63));
        }
        ensure!(first & 0x30 == 0, "invalid AML PkgLength reserved bits");
        let mut length = usize::from(first & 15);
        for i in 0..extra {
            length |= usize::from(self.byte()?) << (4 + 8 * i);
        }
        Ok(length)
    }

    fn package(&mut self) -> Result<Self> {
        let start = self.pos;
        let length = self.length()?;
        let end = start.checked_add(length).context("AML package overflow")?;
        ensure!(
            end >= self.pos && end <= self.end,
            "invalid AML package extent"
        );
        let result = Self {
            bytes: self.bytes,
            pos: self.pos,
            end,
        };
        self.pos = end;
        Ok(result)
    }

    fn segment(&mut self) -> Result<[u8; 4]> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("checked AML name segment");
        ensure!(
            bytes[0] == b'_' || bytes[0].is_ascii_uppercase(),
            "invalid AML NameSeg lead"
        );
        ensure!(
            bytes[1..]
                .iter()
                .all(|b| *b == b'_' || b.is_ascii_uppercase() || b.is_ascii_digit()),
            "invalid AML NameSeg"
        );
        Ok(bytes)
    }

    fn name(&mut self) -> Result<NamePath> {
        let absolute = self.peek()? == b'\\';
        let mut parents = 0;
        if absolute {
            self.byte()?;
        } else {
            while self.peek()? == b'^' {
                self.byte()?;
                parents += 1;
                ensure!(parents <= MAX_DEPTH, "AML parent-prefix limit");
            }
        }
        let count = match self.peek()? {
            0 => {
                self.byte()?;
                0
            }
            b'.' => {
                self.byte()?;
                2
            }
            b'/' => {
                self.byte()?;
                let count = usize::from(self.byte()?);
                ensure!(count > 0, "empty AML MultiNamePath");
                count
            }
            _ => 1,
        };
        ensure!(count <= MAX_DEPTH, "AML name segment limit");
        let segments = (0..count).map(|_| self.segment()).collect::<Result<_>>()?;
        Ok(NamePath {
            absolute,
            parents,
            segments,
        })
    }
}

#[cfg(test)]
#[path = "../../../../tests/image/gcp_aml.rs"]
mod tests;
