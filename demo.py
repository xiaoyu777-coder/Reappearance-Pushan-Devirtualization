"""Build a small real x86-64 interpreter, without an assembler dependency."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def build():
    base, data = 0x100000, 0x200000
    code, labels, fixups = bytearray(), {}, []

    def label(name): labels[name] = base + len(code)
    def emit(hexbytes): code.extend(bytes.fromhex(hexbytes))
    def branch(op, target):
        emit(op)
        fixups.append((len(code), target))
        code.extend(bytes(4))
    def dispatch(): branch('E9', 'dispatch')
    def immediate(): emit('4C0FBE0648FFC6')  # movsx r8,byte[rsi]; inc rsi

    label('dispatch')
    emit('440FB60648FFC6')  # movzx r8d,byte[rsi]; inc rsi
    for opcode, name in [(0x10,'init'),(0x20,'add'),(0x30,'inc'),
                         (0x40,'loop'),(0x50,'sign'),(0x60,'jmp'),(0xff,'exit')]:
        emit('4180F8' + f'{opcode:02x}')
        branch('0F84', name)
    emit('0F0B')  # invalid bytecode -> ud2, never silently ignored
    label('init'); emit('BA00000000'); dispatch()
    label('add'); immediate(); emit('4C01C0'); dispatch()
    label('inc'); emit('48FFC2'); dispatch()
    label('loop'); immediate(); emit('4E8D0C064839CA490F4CF1'); dispatch()
    # r9 = rsi+r8; cmp rdx,rcx; cmovl rsi,r9
    label('sign'); immediate(); emit('4E8D0C064883FF00490F48F1'); dispatch()
    label('jmp'); immediate(); emit('4C01C6'); dispatch()
    label('exit'); emit('90')
    for offset, target in fixups:
        code[offset:offset+4] = (labels[target] - (base+offset+4)).to_bytes(4,'little',signed=True)
    # i=0; if input<0 add -1 else add 1; repeat {acc+=3; ++i} until i>=3.
    # All bytecode targets are relative to the end of the signed immediate.
    bytecode = bytes([0x10,0x50,4,0x20,1,0x60,2,0x20,255,0x20,3,0x30,0x40,251,0xff])
    (ROOT/'demo.bin').write_bytes(code)
    (ROOT/'bytecode.bin').write_bytes(bytecode)
    cfg = {
        'code':'demo.bin','base':base,'entry':labels['dispatch'],
        'stop':[labels['exit']], 'vpc':'rsi', 'output':'rax',
        'registers':['rax','rcx','rdx','rsi','rdi','r8','r9','cf','pf','af','zf','sf','of'],
        'initial':{'rax':'input','rdi':'input','rcx':3,'rdx':0,'rsi':data},
        'readonly':[{'file':'bytecode.bin','address':data}],
        'max_nodes':1000,'max_updates':10000,'max_targets':16,'solver_ms':1000,
    }
    (ROOT/'demo.json').write_text(json.dumps(cfg,indent=2))
    (ROOT/'demo-labels.json').write_text(json.dumps(labels,indent=2))
    print(f'demo: {len(code)} native bytes, {len(bytecode)} bytecode bytes')


if __name__=='__main__': build()
