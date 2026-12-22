import hashlib,json,sys
def receipt(task,finding,amount):
 h=hashlib.sha256(json.dumps([task,finding,amount],sort_keys=True).encode()).hexdigest()
 return {"task":task,"finding":finding,"amount_noid":amount,"receipt":h,"status":"proof-backed"}
if __name__=="__main__":
 print(json.dumps(receipt("audit-1","finding-1",100),indent=2))
