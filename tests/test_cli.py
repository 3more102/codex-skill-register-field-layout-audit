import itertools,json,os,random,subprocess,sys,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'.agents/skills/register-field-layout-audit/scripts/audit.py'
def field(name='x',lsb=0,width=1,reset=0,access='rw'):
    return dict(name=name,lsb=lsb,width=width,reset=reset,access=access)
def doc(width=8,reset=0,reserved=None,fields=None,**flags):
    return {'schema_version':1,'registers':[dict(name='r',width=width,reset=reset,reserved_mask=reserved,fields=[] if fields is None else fields,**flags)]}
class TestCLI(unittest.TestCase):
    def raw(self,raw):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'manifest.json';p.write_bytes(raw)
            proc=subprocess.run([sys.executable,str(SCRIPT),str(p)],capture_output=True,timeout=5)
            self.assertEqual(p.read_bytes(),raw);self.assertFalse(proc.stderr)
            return proc.returncode,json.loads(proc.stdout)
    def call(self,payload):return self.raw(json.dumps(payload).encode())
    def checks(self,payload,code,findings=()):
        rc,out=self.call(payload);self.assertEqual(rc,code)
        if code!=2:self.assertEqual([f['code'] for f in out['registers'][0]['findings']],list(findings))
        else:self.assertEqual(out['status'],'invalid_input')
        return out
    def test_clean(self):self.checks(json.loads((ROOT/'examples/clean.json').read_text()),0)
    def test_conflicts(self):self.checks(json.loads((ROOT/'examples/conflicts.json').read_text()),1,('reset_mismatch','unknown_field_reset','field_overlap','uncovered_bits','reserved_mask_mismatch'))
    def test_boundaries(self):
        r=self.checks(doc(256,fields=[field('x',255,1),field('y',0,255)],require_full_coverage=True),0)
        self.assertEqual(int(r['registers'][0]['covered_mask'],16),2**256-1)
    def test_out_of_range_field(self):
        r=self.checks(doc(fields=[field(lsb=7,width=2)]),1,('field_out_of_range',));self.assertEqual(r['registers'][0]['covered_mask'],'0x0')
    def test_overlap_adjacent(self):self.checks(doc(fields=[field('a',0,4),field('b',4,4)]),0)
    def test_reset_offsets(self):self.checks(doc(reset=0xa0,fields=[field(lsb=4,width=4,reset=10)]),0)
    def test_reset_mismatch(self):self.checks(doc(reset=0xa0,fields=[field(lsb=4,width=4,reset=0)]),1,('reset_mismatch',))
    def test_reset_widths(self):self.checks(doc(8,256,fields=[field(width=2,reset=4)]),1,('register_reset_out_of_range','field_reset_out_of_range'))
    def test_reserved(self):self.checks(doc(reserved='0x3',fields=[field(width=2,access='reserved')]),0)
    def test_reserved_mismatch(self):self.checks(doc(reserved=1,fields=[field(width=2,access='reserved')]),1,('reserved_mask_mismatch',))
    def test_reserved_out_of_range(self):self.checks(doc(reserved=256),1,('reserved_mask_out_of_range',))
    def test_unknowns(self):
        r=self.checks(doc(reset=None,fields=[field(reset=None)]),0)['registers'][0];self.assertFalse(r['reset_register_known']);self.assertEqual(r['field_resets_unknown'],['x']);self.assertEqual(r['reset_fields_compared'],0);self.assertEqual(r['reserved_mask_status'],'not_declared')
    def test_require_known(self):self.checks(doc(reset=None,fields=[field(reset=None)],require_known_reset=True),1,('unknown_register_reset','unknown_field_reset'))
    def test_gap_report(self):
        r=self.checks(doc(fields=[field(lsb=2,width=3)]),0)['registers'][0];self.assertEqual(r['gaps'],[{'lsb':0,'end_exclusive':2},{'lsb':5,'end_exclusive':8}])
    def test_require_coverage(self):self.checks(doc(require_full_coverage=True),1,('uncovered_bits',))
    def test_duplicate_names(self):self.checks(doc(fields=[field(),field()]),2)
    def test_bad_access(self):self.checks(doc(fields=[field(access='auto')]),2)
    def test_bad_integer_type(self):
        for p in [doc(width=True),doc(fields=[field(lsb=-1)]),doc(reset=-1),doc(reset='0xgarbage')]:self.checks(p,2)
    def test_bad_schema(self):
        for p in [None,{},{'schema_version':True,'registers':[]},doc(0),doc(257)]:self.checks(p,2)
    def test_unknown_keys(self):
        p=doc();p['registers'][0]['actual_hardware']=True;self.checks(p,2)
    def test_duplicate_keys(self):self.assertEqual(self.raw(b'{"schema_version":1,"schema_version":1,"registers":[]}')[0],2)
    def test_nonfinite_and_float(self):
        for raw in [b'NaN',b'Infinity',b'1.0',b'1e3',bytes([255]),b'9'*81]:self.assertEqual(self.raw(raw)[0],2)
    def test_size(self):self.assertEqual(self.raw(b' '*1048577)[0],2)
    def test_field_limit(self):self.checks(doc(fields=[field(str(i)) for i in range(65)]),2)
    def test_symlink_fifo_directory(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/'input').write_text(json.dumps(doc()));paths=[p]
            if hasattr(os,'symlink'):(p/'link').symlink_to(p/'input');paths.append(p/'link')
            if hasattr(os,'mkfifo'):os.mkfifo(p/'pipe');paths.append(p/'pipe')
            for path in paths:
                proc=subprocess.run([sys.executable,str(SCRIPT),str(path)],capture_output=True,timeout=5);self.assertEqual(proc.returncode,2)
    def test_seeded_bit_oracle(self):
        rng=random.Random(180321)
        for _ in range(72):
            width=rng.randint(1,32);rows=[field(str(i),off,w) for i in range(rng.randrange(8)) for off in [rng.randrange(width)] for w in [rng.randint(1,width-off)]]
            sets=[set(range(f['lsb'],f['lsb']+f['width'])) for f in rows];overlaps={(rows[i]['name'],rows[j]['name']):sum(1<<b for b in sets[i]&sets[j]) for i,j in itertools.combinations(range(len(rows)),2) if sets[i]&sets[j]};coverage=set().union(*sets)
            rc,r=self.call(doc(width,fields=rows));rr=r['registers'][0];self.assertEqual(rc,int(bool(overlaps)));self.assertEqual(int(rr['covered_mask'],16),sum(1<<b for b in coverage));self.assertEqual(int(rr['uncovered_mask'],16),sum(1<<b for b in set(range(width))-coverage));self.assertEqual({tuple(f['fields']):int(f['mask'],16) for f in rr['findings']},overlaps)
if __name__=='__main__':unittest.main()
