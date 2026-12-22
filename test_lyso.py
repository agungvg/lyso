from lyso import receipt
def test_receipt():
 r=receipt('audit-1','finding-1',100)
 assert r['status']=='proof-backed' and len(r['receipt'])==64
 assert r==receipt('audit-1','finding-1',100)
