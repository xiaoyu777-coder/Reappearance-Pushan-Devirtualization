"""VPC-sensitive constant/TOP fixed-point CFG recovery using Python Triton.

No accumulated path predicates, input generation, opcode-handler mapping, or
trace stitching. Read-only bytecode loads require concrete addresses. Each
native basic block is specialized by its entry VPC; widening is pointwise TOP.
"""
import argparse
from collections import deque
import json
from pathlib import Path
import re
import subprocess
import os
import triton as T


class Unsupported(RuntimeError): pass


class Recovery:
    def __init__(self, path, out):
        self.path, self.out = Path(path).resolve(), Path(out).resolve()
        self.cfg=json.loads(self.path.read_text()); self.out.mkdir(parents=True,exist_ok=True)
        c=self.cfg
        self.code=Path(self.path.parent/c['code']).read_bytes(); self.base=c['base']
        self.ro=[(x['address'],Path(self.path.parent/x['file']).read_bytes()) for x in c.get('readonly',[])]
        self.names=c['registers']; self.vpc=c['vpc']; self.stops=set(c['stop'])
        probe=T.TritonContext(T.ARCH.X86_64)
        self.bits={n:getattr(probe.registers,n).getBitSize() for n in self.names}
        if self.vpc not in self.names: raise Unsupported('VPC must be tracked')
        self.states={};self.nodes={};self.queue=deque();self.pending=set();self.errors=[]
        self.joins=[];self.updates=0;self.queries=0
        self.leaders={c['entry'],*self.stops}
        pc=self.base
        while pc<self.base+len(self.code):
            i=T.Instruction(pc,self.code[pc-self.base:pc-self.base+16]);probe.disassembly(i)
            if not i.getSize(): raise Unsupported(f'decode failed {pc:x}')
            if i.isControlFlow():
                self.leaders.add(i.getNextAddress())
                ops=i.getOperands()
                if ops and ops[0].getType()==T.OPERAND.IMM: self.leaders.add(ops[0].getValue())
            pc+=i.getSize()

    def context(self, state):
        c=T.TritonContext(T.ARCH.X86_64);c.setMode(T.MODE.AST_OPTIMIZATIONS,True)
        c.setSolverTimeout(self.cfg['solver_ms']);a=c.getAstContext()
        c.setConcreteMemoryAreaValue(self.base,self.code)
        for addr,b in self.ro:c.setConcreteMemoryAreaValue(addr,b)
        for n in self.names:
            reg=getattr(c.registers,n);v=state[n]
            if v is not None:c.setConcreteRegisterValue(reg,v)
            else:
                bits=max(8,self.bits[n]);v=c.newSymbolicVariable(bits,'in_'+n)
                ast=a.variable(v)
                if self.bits[n]<bits:ast=a.extract(self.bits[n]-1,0,ast)
                c.assignSymbolicExpressionToRegister(c.newSymbolicExpression(ast,'block input'),reg)
        return c

    def values(self,c,expr,limit):
        """Enumerate outputs, NOT inputs; no c.getPathPredicate() is queried."""
        if not expr.isSymbolized():return [expr.evaluate()]
        a=c.getAstContext();pred=a.equal(a.bv(0,1),a.bv(0,1));values=[]
        old={v.getId():c.getConcreteVariableValue(v) for v in c.getSymbolicVariables().values()}
        try:
            while True:
                model,status,_=c.getModel(pred,True,self.cfg['solver_ms']);self.queries+=1
                if status==T.SOLVER_STATE.UNSAT:return values
                if status!=T.SOLVER_STATE.SAT:raise Unsupported(f'solver status {status}')
                for vid,m in model.items():c.setConcreteVariableValue(c.getSymbolicVariable(vid),m.getValue())
                value=expr.evaluate()
                if value in values:raise Unsupported('enumerator failed to exclude a value')
                if len(values)>=limit:raise Unsupported(f'target enumeration exceeds {limit}')
                values.append(value)
                pred=a.land([pred,a.distinct(expr,a.bv(value,expr.getBitvectorSize()))])
        finally:
            for vid,v in old.items():c.setConcreteVariableValue(c.getSymbolicVariable(vid),v)

    def join(self,key,incoming):
        if key not in self.states:
            if len(self.states)>=self.cfg['max_nodes']:raise Unsupported('node limit')
            self.states[key]=dict(incoming);changed=True
        else:
            s=self.states[key];changed=False
            for n in self.names:
                if s[n] is not None and s[n]!=incoming[n]:
                    self.joins.append({'node':self.ident(key),'register':n,'old':s[n],'new':incoming[n]})
                    s[n]=None;changed=True
        if changed and key not in self.pending:self.queue.append(key);self.pending.add(key)

    @staticmethod
    def ident(key):return f'n_{key[0]:x}_{key[1]:x}'

    def execute(self,key):
        state=self.states[key];c=self.context(state);a=c.getAstContext();pc=key[0]
        instructions=[]
        while True:
            if not self.base<=pc<self.base+len(self.code):raise Unsupported(f'PC outside code: {pc:x}')
            i=T.Instruction(pc,self.code[pc-self.base:pc-self.base+16]);c.disassembly(i)
            if i.isControlFlow() and not i.isBranch():raise Unsupported(f'CALL/RET requires summary: {i}')
            if c.processing(i)!=T.EXCEPTION.NO_FAULT:raise Unsupported(f'unsupported instruction: {i}')
            tracked=set(self.names)|{'rip'}
            for reg,_ in i.getWrittenRegisters():
                if c.getParentRegister(reg).getName() not in tracked:
                    raise Unsupported(f'untracked write: {reg}')
            for reg,_ in i.getReadRegisters():
                if c.getParentRegister(reg).getName() not in tracked:
                    raise Unsupported(f'untracked read: {reg}')
            if i.getStoreAccess():raise Unsupported(f'mutable guest memory unsupported: {i}')
            for mem,_ in i.getLoadAccess():
                address=mem.getAddress()
                if self.values(c,mem.getLeaAst(),1)!=[address]:raise Unsupported('nonconstant memory address')
                if not any(start<=address and address+mem.getSize()<=start+len(data) for start,data in self.ro):
                    raise Unsupported(f'load outside read-only mappings: {address:x}')
            if i.getUndefinedRegisters():raise Unsupported(f'undefined flags need explicit model: {i}')
            instructions.append({'address':pc,'asm':i.getDisassembly()})
            c.clearPathConstraints()  # Drop even constraints implicitly added by Triton.
            pc=i.getNextAddress()
            if i.isBranch() or pc in self.leaders:break
            if len(instructions)>1000:raise Unsupported('basic-block instruction limit')
        nextpc=c.getRegisterAst(c.registers.rip);vpc=c.getRegisterAst(getattr(c.registers,self.vpc))
        if self.bits[self.vpc]!=64:raise Unsupported('prototype requires 64-bit VPC')
        pairs=self.values(c,a.concat([nextpc,vpc]),self.cfg['max_targets'])
        out={n:None if c.getRegisterAst(getattr(c.registers,n)).isSymbolized()
             else c.getRegisterAst(getattr(c.registers,n)).evaluate() for n in self.names}
        successors=[]
        for pair in pairs:
            dst,v=pair>>64,pair&((1<<64)-1)
            successor=(dst,v);new=dict(out);new[self.vpc]=v
            if dst not in self.stops:self.join(successor,new)
            successors.append({'pc':dst,'vpc':v,'node':self.ident(successor),'exit':dst in self.stops})
        # Save the context only for its stable input ASTs and final expression export.
        self.nodes[key]={'context':c,'instructions':instructions,'successors':successors,'next':nextpc}

    def expression(self,c,ast,name):
        text=c.liftToLLVM(c.newSymbolicExpression(ast,'block output'),name,False)
        # Export references are local to this function; map by symbolic variable ID.
        aliases={'SymVar_'+str(v.getId()):v.getAlias() for v in c.getSymbolicVariables().values()}
        text=re.sub(r'%SymVar_\d+',lambda m:'%'+aliases[m.group(0)[1:]],text)
        file=name+'.ll';(self.out/file).write_text(text)
        return file

    def run(self):
        initial={n:self.cfg.get('initial',{}).get(n) for n in self.names}
        abstract={n:v if isinstance(v,int) else None for n,v in initial.items()}
        if abstract[self.vpc] is None:raise Unsupported('initial VPC must be concrete')
        self.entry=(self.cfg['entry'],abstract[self.vpc]);self.join(self.entry,abstract)
        while self.queue:
            key=self.queue.popleft();self.pending.remove(key);self.updates+=1
            if self.updates>self.cfg['max_updates']:self.errors.append('fixed-point update limit');break
            try:self.execute(key)
            except Unsupported as e:self.errors.append(f'{self.ident(key)}: {e}')
        manifest={'status':'partial' if self.errors else 'recovered','errors':self.errors,
                  'entry':self.ident(self.entry),'registers':self.names,'bits':self.bits,
                  'initial':initial,'vpc':self.vpc,'output':self.cfg['output'],
                  'updates':self.updates,'solver_queries':self.queries,'joins':self.joins,'nodes':[]}
        for key,node in sorted(self.nodes.items()):
            c=node['context'];name=self.ident(key)
            updates={n:self.expression(c,c.getRegisterAst(getattr(c.registers,n)),name+'_'+n) for n in self.names}
            nextfn=self.expression(c,node['next'],name+'_next')
            manifest['nodes'].append({'id':name,'pc':key[0],'vpc':key[1],
                'state':self.states[key],'updates':updates,'next':nextfn,
                'instructions':node['instructions'],'successors':node['successors']})
        (self.out/'cfg.json').write_text(json.dumps(manifest,indent=2))
        print(json.dumps({k:manifest[k] for k in ['status','errors','updates','solver_queries']}),
              'nodes',len(manifest['nodes']),'widenings',len(self.joins))
        return manifest


def main():
    p=argparse.ArgumentParser();p.add_argument('config');p.add_argument('--out',default='out')
    p.add_argument('--backend');p.add_argument('--llvm',default=r'path\to\your\llvm')
    args=p.parse_args();r=Recovery(args.config,args.out);manifest=r.run()
    if manifest['status']=='partial':raise SystemExit(2)
    if args.backend:
        env=dict(os.environ,PATH=r'path\to\msys64\mingw64\bin;'+os.environ['PATH'])
        subprocess.run([args.backend,str(r.out/'cfg.json'),str(r.out/'flat.ll')],check=True,env=env)
        subprocess.run([str(Path(args.llvm)/'opt.exe'),'-passes=always-inline,sroa,mem2reg,instcombine,simplifycfg,gvn,adce,globaldce',
                        '-verify-each','-S',str(r.out/'flat.ll'),'-o',str(r.out/'recovered.ll')],check=True)


if __name__=='__main__':main()
