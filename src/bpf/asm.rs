//! Enough of an eBPF assembler for the two programs: instructions are emitted by
//! methods named after them, jumps go to labels resolved at the end.

/// Registers: `R0` returns, `R1`-`R5` pass arguments and do not survive calls,
/// `R6`-`R9` do, `R10` is the frame pointer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reg(u8);

pub const R0: Reg = Reg(0);
pub const R1: Reg = Reg(1);
pub const R2: Reg = Reg(2);
pub const R3: Reg = Reg(3);
pub const R4: Reg = Reg(4);
pub const R5: Reg = Reg(5);
pub const R6: Reg = Reg(6);
pub const R7: Reg = Reg(7);
pub const R8: Reg = Reg(8);
pub const R9: Reg = Reg(9);
pub const FP: Reg = Reg(10);

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    pub code: u8,
    /// Destination register in the low half, source in the high one.
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Label(usize);

/// Access sizes, from linux/bpf_common.h.
#[derive(Clone, Copy)]
pub enum Size {
    U8 = 0x10,
    U16 = 0x08,
    U32 = 0x00,
    U64 = 0x18,
}

/// Jump conditions; `S` ones compare as signed, `Set` tests for bits in common.
#[derive(Clone, Copy)]
pub enum Cond {
    Eq = 0x10,
    Gt = 0x20,
    Set = 0x40,
    Ne = 0x50,
    Le = 0xb0,
    Sle = 0xd0,
}

// Instruction classes, operations and sources, from linux/bpf_common.h and bpf.h.
const LD: u8 = 0x00;
const LDX: u8 = 0x01;
const ST: u8 = 0x02;
const STX: u8 = 0x03;
const ALU: u8 = 0x04;
const JMP: u8 = 0x05;
const JMP32: u8 = 0x06;
const ALU64: u8 = 0x07;
const MEM: u8 = 0x60;
const ATOMIC: u8 = 0xc0;
const IMM_DW: u8 = 0x18;
const K: u8 = 0x00;
const X: u8 = 0x08;
const ADD: u8 = 0x00;
const SUB: u8 = 0x10;
const OR: u8 = 0x40;
const AND: u8 = 0x50;
const LSH: u8 = 0x60;
const RSH: u8 = 0x70;
const XOR: u8 = 0xa0;
const MOV: u8 = 0xb0;
const END: u8 = 0xd0;
const TO_BE: u8 = 0x08;
const CALL: u8 = 0x80;
const EXIT: u8 = 0x90;
const FETCH: i32 = 0x01;
/// Source register of a 64-bit immediate load whose value is a map's descriptor.
const PSEUDO_MAP_FD: u8 = 1;

#[derive(Default)]
pub struct Asm {
    insns: Vec<Insn>,
    labels: Vec<Option<usize>>,
    jumps: Vec<(usize, Label)>,
}

impl Asm {
    fn emit(&mut self, code: u8, dst: Reg, src: Reg, off: i16, imm: i32) {
        self.insns.push(Insn {
            code,
            regs: dst.0 | src.0 << 4,
            off,
            imm,
        });
    }

    pub fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len() - 1)
    }

    /// Places `label` at the next instruction.
    pub fn bind(&mut self, label: Label) {
        assert!(self.labels[label.0].is_none(), "label bound twice");
        self.labels[label.0] = Some(self.insns.len());
    }

    pub fn mov(&mut self, dst: Reg, src: Reg) {
        self.emit(ALU64 | MOV | X, dst, src, 0, 0);
    }

    pub fn mov_imm(&mut self, dst: Reg, imm: i32) {
        self.emit(ALU64 | MOV | K, dst, R0, 0, imm);
    }

    /// A 64-bit constant, in two instructions.
    pub fn mov64_imm(&mut self, dst: Reg, imm: u64) {
        self.emit(LD | IMM_DW, dst, R0, 0, imm as i32);
        self.emit(0, R0, R0, 0, (imm >> 32) as i32);
    }

    pub fn add(&mut self, dst: Reg, src: Reg) {
        self.emit(ALU64 | ADD | X, dst, src, 0, 0);
    }

    pub fn add_imm(&mut self, dst: Reg, imm: i32) {
        self.emit(ALU64 | ADD | K, dst, R0, 0, imm);
    }

    pub fn sub(&mut self, dst: Reg, src: Reg) {
        self.emit(ALU64 | SUB | X, dst, src, 0, 0);
    }

    pub fn sub_imm(&mut self, dst: Reg, imm: i32) {
        self.emit(ALU64 | SUB | K, dst, R0, 0, imm);
    }

    pub fn or(&mut self, dst: Reg, src: Reg) {
        self.emit(ALU64 | OR | X, dst, src, 0, 0);
    }

    pub fn and_imm(&mut self, dst: Reg, imm: i32) {
        self.emit(ALU64 | AND | K, dst, R0, 0, imm);
    }

    pub fn lsh_imm(&mut self, dst: Reg, imm: i32) {
        self.emit(ALU64 | LSH | K, dst, R0, 0, imm);
    }

    pub fn rsh_imm(&mut self, dst: Reg, imm: i32) {
        self.emit(ALU64 | RSH | K, dst, R0, 0, imm);
    }

    pub fn xor(&mut self, dst: Reg, src: Reg) {
        self.emit(ALU64 | XOR | X, dst, src, 0, 0);
    }

    pub fn xor_imm(&mut self, dst: Reg, imm: i32) {
        self.emit(ALU64 | XOR | K, dst, R0, 0, imm);
    }

    /// 32-bit exclusive or, which leaves the high half cleared.
    pub fn xor32_imm(&mut self, dst: Reg, imm: u32) {
        self.emit(ALU | XOR | K, dst, R0, 0, imm as i32);
    }

    /// Converts the low `bits` of `dst` between host and network order, clearing the
    /// others.
    pub fn be(&mut self, dst: Reg, bits: i32) {
        self.emit(ALU | END | TO_BE, dst, R0, 0, bits);
    }

    pub fn load(&mut self, size: Size, dst: Reg, src: Reg, off: i16) {
        self.emit(LDX | MEM | size as u8, dst, src, off, 0);
    }

    pub fn store(&mut self, size: Size, dst: Reg, off: i16, src: Reg) {
        self.emit(STX | MEM | size as u8, dst, src, off, 0);
    }

    pub fn store_imm(&mut self, size: Size, dst: Reg, off: i16, imm: i32) {
        self.emit(ST | MEM | size as u8, dst, R0, off, imm);
    }

    /// Atomically adds `src` to the 32 bits at `dst + off`, and sets `src` to what
    /// they were.
    pub fn fetch_add32(&mut self, dst: Reg, off: i16, src: Reg) {
        self.emit(
            STX | ATOMIC | Size::U32 as u8,
            dst,
            src,
            off,
            i32::from(ADD) | FETCH,
        );
    }

    pub fn load_map(&mut self, dst: Reg, fd: i32) {
        self.emit(LD | IMM_DW, dst, Reg(PSEUDO_MAP_FD), 0, fd);
        self.emit(0, R0, R0, 0, 0);
    }

    pub fn jump(&mut self, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.emit(JMP, R0, R0, 0, 0);
    }

    pub fn jump_if(&mut self, cond: Cond, dst: Reg, src: Reg, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.emit(JMP | cond as u8 | X, dst, src, 0, 0);
    }

    pub fn jump_if_imm(&mut self, cond: Cond, dst: Reg, imm: i32, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.emit(JMP | cond as u8 | K, dst, R0, 0, imm);
    }

    /// Compares the low 32 bits only.
    pub fn jump32_if(&mut self, cond: Cond, dst: Reg, src: Reg, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.emit(JMP32 | cond as u8 | X, dst, src, 0, 0);
    }

    /// Compares the low 32 bits only.
    pub fn jump32_if_imm(&mut self, cond: Cond, dst: Reg, imm: i32, to: Label) {
        self.jumps.push((self.insns.len(), to));
        self.emit(JMP32 | cond as u8 | K, dst, R0, 0, imm);
    }

    pub fn call(&mut self, helper: i32) {
        self.emit(JMP | CALL, R0, R0, 0, helper);
    }

    pub fn exit(&mut self) {
        self.emit(JMP | EXIT, R0, R0, 0, 0);
    }

    /// Resolves jumps, which count instructions from the one after.
    pub fn finish(mut self) -> Vec<Insn> {
        for &(at, to) in &self.jumps {
            let target = self.labels[to.0].expect("a bound label");
            let off = target as isize - at as isize - 1;
            self.insns[at].off = i16::try_from(off).expect("a jump within range");
        }
        self.insns
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jumps_count_from_the_next_instruction() {
        let mut asm = Asm::default();
        let (back, ahead) = (asm.label(), asm.label());
        asm.bind(back);
        asm.jump_if_imm(Cond::Eq, R1, 0, ahead);
        asm.mov_imm(R0, 1);
        asm.jump(back);
        asm.bind(ahead);
        asm.exit();
        let insns = asm.finish();
        assert_eq!(insns[0].off, 2);
        assert_eq!(insns[2].off, -3);
        assert_eq!(insns[0].code, 0x15);
        assert_eq!(insns[0].regs, 1);
    }

    #[test]
    fn encodings_match_the_kernel() {
        let mut asm = Asm::default();
        let start = asm.label();
        asm.bind(start);
        asm.load_map(R1, 7);
        asm.fetch_add32(R7, 8, R1);
        asm.be(R2, 16);
        asm.store(Size::U16, FP, -8, R3);
        asm.jump32_if_imm(Cond::Sle, R4, 0, start);
        asm.mov64_imm(R5, 0x0123_4567_89ab_cdef);
        asm.or(R1, R2);
        asm.xor(R3, R4);
        asm.jump32_if(Cond::Eq, R5, R0, start);
        asm.jump_if_imm(Cond::Set, R6, 8, start);
        let insns = asm.finish();
        assert_eq!(
            (insns[0].code, insns[0].regs, insns[0].imm),
            (0x18, 0x11, 7)
        );
        assert_eq!(
            insns[1],
            Insn {
                code: 0x00,
                regs: 0,
                off: 0,
                imm: 0
            }
        );
        assert_eq!(
            (insns[2].code, insns[2].regs, insns[2].imm),
            (0xc3, 0x17, 1)
        );
        assert_eq!((insns[3].code, insns[3].imm), (0xdc, 16));
        assert_eq!((insns[4].code, insns[4].regs), (0x6b, 0x3a));
        assert_eq!(insns[5].code, 0xd6);
        assert_eq!(
            (insns[6].code, insns[6].regs, insns[6].imm as u32),
            (0x18, 5, 0x89ab_cdef)
        );
        assert_eq!((insns[7].code, insns[7].imm), (0, 0x0123_4567));
        assert_eq!((insns[8].code, insns[8].regs), (0x4f, 0x21));
        assert_eq!((insns[9].code, insns[9].regs), (0xaf, 0x43));
        assert_eq!((insns[10].code, insns[10].regs), (0x1e, 0x05));
        assert_eq!(
            (insns[11].code, insns[11].regs, insns[11].imm),
            (0x45, 6, 8)
        );
    }
}
