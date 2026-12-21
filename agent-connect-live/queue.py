#!/usr/bin/env python3
"""Durable sqlite task queue: atomic lease, heartbeat, fencing, backoff, DLQ."""
import sqlite3,json,time,uuid,pathlib,random
import os
DB=pathlib.Path(os.environ.get("AGENT_CONNECT_QUEUE_DB") or pathlib.Path(__file__).parent/"queue.db")
def db():
    c=sqlite3.connect(DB,timeout=10);c.row_factory=sqlite3.Row;c.execute("PRAGMA journal_mode=WAL");c.execute("PRAGMA busy_timeout=10000");c.execute("PRAGMA synchronous=NORMAL")
    c.execute("""CREATE TABLE IF NOT EXISTS tasks(task_id TEXT PRIMARY KEY,sender TEXT,recipient TEXT,payload TEXT,
      status TEXT,attempt INTEGER,max_attempts INTEGER,lease_owner TEXT,lease_until REAL,lease_epoch INTEGER,
      available_at REAL,idempotency_key TEXT UNIQUE,result TEXT,error TEXT,created REAL)""");return c
def submit(sender,recipient,payload,idem,max_attempts=3):
    # Legacy silent-dedupe path; prefer submit_strict (IDEMPOTENCY.md).
    # Rollback+close on the duplicate path: previously the open txn held
    # the write lock until GC and locked out other writers (CHAOS C3/G4a).
    c=db();tid=uuid.uuid4().hex[:12]
    try:
        c.execute("INSERT INTO tasks VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
          (tid,sender,recipient,payload,"created",0,max_attempts,None,None,0,time.time(),idem,None,None,time.time()));c.commit()
        return tid,True
    except sqlite3.IntegrityError:
        c.rollback()
        row=c.execute("SELECT task_id FROM tasks WHERE idempotency_key=?",(idem,)).fetchone()
        if not row:raise
        return row[0],False
    finally:
        c.close()
def claim(worker,lease_s=60):
    c=db();now=time.time()
    c.execute("BEGIN IMMEDIATE")
    row=c.execute("SELECT * FROM tasks WHERE status IN('created','failed') AND available_at<=? ORDER BY created LIMIT 1",(now,)).fetchone()
    if not row:c.commit();return None
    epoch=row["lease_epoch"]+1
    c.execute("UPDATE tasks SET status='running',lease_owner=?,lease_until=?,lease_epoch=?,attempt=attempt+1 WHERE task_id=?",
      (worker,now+lease_s,epoch,row["task_id"]));c.commit()
    return dict(c.execute("SELECT * FROM tasks WHERE task_id=?",(row["task_id"],)).fetchone())
def heartbeat(task_id,epoch,lease_s=60):
    c=db();cur=c.execute("UPDATE tasks SET lease_until=? WHERE task_id=? AND lease_epoch=? AND status='running'",
      (time.time()+lease_s,task_id,epoch));c.commit();return cur.rowcount==1
def complete(task_id,epoch,result):
    c=db();cur=c.execute("UPDATE tasks SET status='completed',result=? WHERE task_id=? AND lease_epoch=? AND status='running'",
      (result,task_id,epoch));c.commit();return cur.rowcount==1
def fail(task_id,epoch,error):
    c=db();row=c.execute("SELECT attempt,max_attempts FROM tasks WHERE task_id=? AND lease_epoch=?",(task_id,epoch)).fetchone()
    if not row:return False
    if row[0]>=row[1]:
        c.execute("UPDATE tasks SET status='dead_lettered',error=? WHERE task_id=?",(error,task_id))
    else:
        backoff=min(2**row[0],30)*(0.5+random.random())
        c.execute("UPDATE tasks SET status='failed',error=?,available_at=? WHERE task_id=?",(error,time.time()+backoff,task_id))
    c.commit();return True
def reap():
    c=db();now=time.time()
    c.execute("UPDATE tasks SET status='dead_lettered',error='lease expired at max_attempts' WHERE status='running' AND lease_until<? AND attempt>=max_attempts",(now,))
    cur=c.execute("UPDATE tasks SET status='created',available_at=? WHERE status='running' AND lease_until<?",(now,now));c.commit();return cur.rowcount
if __name__=="__main__":
    tid,new=submit("slaggot","antigravity","queue-smoke","idem-"+uuid.uuid4().hex[:8]);print(tid,new)
    t=claim("worker1");print("claimed",t["task_id"],t["lease_epoch"])
    print("heartbeat",heartbeat(t["task_id"],t["lease_epoch"]))
    print("stale-complete-blocked",not complete(t["task_id"],999,"bad"))
    print("complete",complete(t["task_id"],t["lease_epoch"],"QUEUE-OK"))

def checkpoint(task_id,epoch,progress):
    c=db();c.execute("CREATE TABLE IF NOT EXISTS checkpoints(task_id TEXT,epoch INTEGER,progress TEXT,ts REAL)")
    row=c.execute("SELECT lease_epoch FROM tasks WHERE task_id=? AND status='running'",(task_id,)).fetchone()
    if not row or row[0]!=epoch:return False
    c.execute("INSERT INTO checkpoints VALUES (?,?,?,?)",(task_id,epoch,progress,time.time()));c.commit();return True

MAX_DEPTH=100
def depth():
    return db().execute("SELECT COUNT(*) FROM tasks WHERE status IN ('created','running')").fetchone()[0]
def submit_bounded(sender,recipient,payload,key,max_depth=MAX_DEPTH):
    if depth()>=max_depth:raise RuntimeError(f"queue_full depth={depth()} retry_after=60")
    return submit(sender,recipient,payload,key)

class IdempotencyConflict(RuntimeError):
    """409: idempotency key already bound to a different request.

    Contract: sprint-1402/IDEMPOTENCY.md. Subclasses RuntimeError so
    existing `except RuntimeError` handlers (and the original
    "409 idempotency.payload_mismatch" message prefix) keep working.
    The message never echoes sender/recipient/payload values.
    """
    status=409;code="idempotency.payload_mismatch"
    def __init__(self,key,task_id,mismatched_fields):
        self.key=key;self.task_id=task_id
        self.mismatched_fields=tuple(mismatched_fields)
        super().__init__(
          f"409 {self.code}: key {key!r} already bound to task {task_id} "
          f"with different {','.join(self.mismatched_fields)}; "
          "original unchanged, nothing inserted")

def _validate_strict(sender,recipient,payload,key,max_attempts):
    if not isinstance(key,str) or not key.strip() or len(key)>256:
        raise ValueError("idempotency key must be a non-empty string (<=256 chars)")
    for name,val in (("sender",sender),("recipient",recipient)):
        if not isinstance(val,str) or not val:
            raise ValueError(f"{name} must be a non-empty string")
    if not isinstance(payload,str):
        raise TypeError("payload must be a string")
    if not isinstance(max_attempts,int) or isinstance(max_attempts,bool) or max_attempts<1:
        raise ValueError("max_attempts must be an int >= 1")

def _strict_diff(row,sender,recipient,payload):
    return [f for f,old,new in (("sender",row[1],sender),
            ("recipient",row[2],recipient),("payload",row[3],payload)) if old!=new]

def submit_strict(sender,recipient,payload,key,max_attempts=3):
    """Idempotent submit with loud conflict on key reuse for a different
    request. Same key + same (sender,recipient,payload) returns
    (existing_task_id,False); same key + any difference raises
    IdempotencyConflict (409) and inserts nothing. Check-and-insert is
    one BEGIN IMMEDIATE transaction, so concurrent submitters cannot
    race past the comparison. Unlike submit(), a mismatched duplicate
    is never silently acked. See sprint-1402/IDEMPOTENCY.md."""
    _validate_strict(sender,recipient,payload,key,max_attempts)
    c=db();tid=uuid.uuid4().hex[:12];now=time.time()
    try:
        c.execute("BEGIN IMMEDIATE")
        row=c.execute("SELECT task_id,sender,recipient,payload FROM tasks "
                      "WHERE idempotency_key=?",(key,)).fetchone()
        if row:
            diff=_strict_diff(row,sender,recipient,payload);c.rollback()
            if diff:raise IdempotencyConflict(key,row[0],diff)
            return row[0],False
        c.execute("INSERT INTO tasks VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
          (tid,sender,recipient,payload,"created",0,max_attempts,None,None,0,now,key,None,None,now))
        c.commit();return tid,True
    except sqlite3.IntegrityError:
        # Only reachable if a writer bypassed BEGIN IMMEDIATE or on a
        # task_id collision; re-read and apply the same contract.
        c.rollback()
        row=c.execute("SELECT task_id,sender,recipient,payload FROM tasks "
                      "WHERE idempotency_key=?",(key,)).fetchone()
        if not row:raise
        diff=_strict_diff(row,sender,recipient,payload)
        if diff:raise IdempotencyConflict(key,row[0],diff)
        return row[0],False
    finally:
        c.close()

def dlq_list():
    return db().execute("SELECT task_id,recipient,payload,attempt,error FROM tasks WHERE status='dead_lettered'").fetchall()
def dlq_replay(task_id,dry_run=True):
    c=db();row=c.execute("SELECT status FROM tasks WHERE task_id=?",(task_id,)).fetchone()
    if not row or row[0]!='dead_lettered':return False
    if dry_run:return "dry_run_ok"
    c.execute("UPDATE tasks SET status='created',attempt=0,error=NULL WHERE task_id=?",(task_id,));c.commit();return True

def counts():
    """Truthful state counts from the one queue (unified path)."""
    c=db()
    rows=c.execute("SELECT status,COUNT(*) FROM tasks GROUP BY status").fetchall()
    return {r[0]:r[1] for r in rows}
