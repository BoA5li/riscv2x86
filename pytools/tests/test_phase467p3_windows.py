import unittest
from riscv2x86_py.l3_private_access import verify
from riscv2x86_py.l3_local_region import window


def word(w, n=4):
    return w.to_bytes(n,'little')


def frame(offset=16, width=4):
    return dict(objectBytes=32,accesses=[dict(kind=k,widthBytes=width,offset=offset)
                                       for k in ('store','load')])


def stack(*body):
    return [word(0xfe010113),*body,word(0x02010113)]


def machine(lines, op='fetch_add', width=64):
    rows=[]
    pc=0x1000
    for line in lines:
        raw=bytes.fromhex(line)
        rows.append((pc,raw))
        pc+=len(raw)
    return window(rows,dict(roles=[0,1,2],operation=dict(width_bits=width,
                  rmw_operation=op,result_semantics='old_value')),'target')


ADD=['48897c24f8','4889f0','f0480fc14424f8','488b4c24f8','c3']
XOR=['897c24fc','8b4424fc','89c7','89c1','31f7','f00fb17c24fc','75f2','8b4424fc','c3']


class Windows(unittest.TestCase):
    def test_direct_frame(self):
        verify(stack(word(0x00b12023),word(0x00012503)),frame(0))
        verify(stack(word(0xc02e,2),word(0x4502,2)),frame(0))
        verify(stack(word(0xe02e,2),word(0x6502,2)),frame(0,8))

    def test_derived(self):
        for add in [word(0x01010613),word(0x0810,2)]:
            verify(stack(add,word(0xb62023),word(0x62503)),frame())
            verify(stack(add,word(0xc20c,2),word(0x4208,2)),frame())

    def test_private_rejections(self):
        a,b,c=word(0x01010613),word(0xb62023),word(0x62503)
        for seq in [stack(a,b,b,c),stack(a,c,b),stack(a,b,word(0x462503)),
                    stack(a,b,word(0x63503)),stack(word(0x02010613),b,c),
                    stack(word(0x61013),b,c),stack(word(0,2),b,c),
                    stack(a,b,c)[:-1]+[word(0x1010113)],stack(a,b,c,word(0x13))]:
            with self.subTest(seq=seq),self.assertRaises(ValueError):
                verify(seq,frame())

    def test_copy(self):
        self.assertEqual(machine(ADD)['instruction']['inputRegister'],0)
        self.assertEqual(machine([ADD[1],ADD[0],*ADD[2:]])['instruction']['width'],64)
        machine([ADD[0],'f0480fc17424f8',*ADD[3:]])
        machine(['897c24fc','f00fc17424fc','8b4424fc','c3'],width=32)

    def test_invalid_copy(self):
        for i,code in [(1,'4889f8'),(1,'89f0'),(1,'4889e0'),(2,'480fc14424f8'),
                       (2,'f00fc14424f8'),(3,'488b4c24f0')]:
            with self.subTest(code=code),self.assertRaises(ValueError):
                machine(ADD[:i]+[code]+ADD[i+1:])

    def test_retry(self):
        for code,op in [('31f7','xor'),('21f7','and'),('09f7','or')]:
            m=machine(XOR[:4]+[code]+XOR[5:],'fetch_'+op,32)
            self.assertEqual(m['initialReadPC'],m['pcs'][1])
            self.assertEqual(m['retryPCs'],m['pcs'][2:7])
            self.assertEqual(m['instruction']['resultRegister'],0)
        machine(['48897c24f8','488b4424f8','4889c7','4889c1','4831f7',
                 'f0480fb17c24f8','75ee','488b4424f8','c3'],'fetch_xor',64)

    def test_bad_retry(self):
        for i,code in [(4,'21f7'),(4,'31d7'),(4,'31f6'),(5,'0fb17c24fc'),
                       (5,'f00fb14c24fc'),(6,'74f2'),(6,'75f0'),(7,'8b4424f8')]:
            with self.subTest(code=code),self.assertRaises(ValueError):
                machine(XOR[:i]+[code]+XOR[i+1:],'fetch_xor',32)

    def test_protected_stack_windows(self):
        guard=['4883ec18','64488b042528000000','4889442408','31c0']
        for code,op,width in [
            (['897c2404','f00fc1742404','8b442404','488b4c2408'],'fetch_add',32),
            (['48893c24','4889f0','f0480fc10424','488b0c24','48890a'],'fetch_add',64),
            (['897c2404','8b442404','89c7','89c1','31f7','f00fb17c2404','75f2',
              '8b442404','488902'],'fetch_xor',32)]:
            guarded=machine(guard+code,op,width)
            self.assertEqual(guarded['byteWindow'],''.join(code[:-1]))
            self.assertEqual(bool(guarded['retryPCs']),op=='fetch_xor')

    def test_guard_rejections(self):
        guard=['4883ec18','64488b042528000000','4889442408','31c0']
        code=['48893c24','4889f0','f0480fc10424','488b0c24','c3']
        for i,bad in [(0,'4883ec08'),(1,'64488b042530000000'),(1,'65488b042528000000'),
                      (2,'4889442404'),(2,'48894c2408'),(3,'31f6')]:
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                machine(guard[:i]+[bad]+guard[i+1:]+code)
        for extra in [guard,['4883ec10'],['488b0424']]:
            with self.assertRaises(ValueError):
                machine(guard+extra+code)
        with self.assertRaises(ValueError):
            machine(guard+code[:1]+code[2:])
