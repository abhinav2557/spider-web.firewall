"""Spider-Web Firewall V2 — defensive desktop prototype.

This build provides local demo telemetry, explainable risk scoring, a SQLite
append-only-style hash-chained audit log, and a policy review queue. It does
NOT inspect packets, browse the network, block traffic, or change OS firewall
settings. All generated events are synthetic examples.
"""
from __future__ import annotations
import hashlib, json, random, sqlite3, time
from datetime import datetime, timezone
import tkinter as tk
from tkinter import ttk, messagebox
from urllib.parse import urlparse

APP = "SPIDER-WEB FIREWALL V2"
DB = "spider_web_v2.db"
BG, PANEL, PANEL2 = "#08111f", "#111e31", "#172840"
TEXT, MUTED, CYAN, GREEN, AMBER, RED = "#e8f1ff", "#91a7c3", "#62d9ef", "#5ee0ad", "#f4c56a", "#ff7185"

class Store:
    def __init__(self, path=DB):
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, category TEXT,
          severity TEXT, title TEXT, detail TEXT, status TEXT, prev_hash TEXT, entry_hash TEXT)""")
        self.db.commit()
        if not self.db.execute("SELECT 1 FROM events LIMIT 1").fetchone():
            self.add("SYSTEM", "INFO", "Spider-Web V2 initialized", "Local demo mode. No device firewall settings were changed.", "INFO")

    def add(self, category, severity, title, detail, status="REVIEW"):
        prev = self.db.execute("SELECT entry_hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = prev[0] if prev else "GENESIS"
        ts = datetime.now(timezone.utc).isoformat()
        raw = "|".join([ts, category, severity, title, detail, status, prev_hash])
        digest = hashlib.sha256(raw.encode()).hexdigest()
        self.db.execute("INSERT INTO events(ts,category,severity,title,detail,status,prev_hash,entry_hash) VALUES(?,?,?,?,?,?,?,?)",
                        (ts, category, severity, title, detail, status, prev_hash, digest))
        self.db.commit()

    def rows(self, limit=150):
        return self.db.execute("SELECT id,ts,category,severity,title,detail,status,entry_hash FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()

    def verify(self):
        rows = self.db.execute("SELECT ts,category,severity,title,detail,status,prev_hash,entry_hash FROM events ORDER BY id").fetchall()
        prev = "GENESIS"
        for ts, cat, sev, title, detail, status, stored_prev, digest in rows:
            raw = "|".join([ts,cat,sev,title,detail,status,stored_prev])
            if stored_prev != prev or hashlib.sha256(raw.encode()).hexdigest() != digest:
                return False, len(rows)
            prev = digest
        return True, len(rows)

class App:
    def __init__(self, root):
        self.root=root; self.root.title(APP); self.root.geometry("1180x780"); self.root.minsize(960,650); self.root.configure(bg=BG)
        self.store=Store(); self.monitor=True; self.counts={"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
        self.style(); self.build(); self.refresh()

    def style(self):
        s=ttk.Style(); s.theme_use("clam")
        s.configure("Treeview", background=PANEL, foreground=TEXT, fieldbackground=PANEL, rowheight=29, borderwidth=0)
        s.configure("Treeview.Heading", background=PANEL2, foreground=CYAN, font=("Segoe UI",9,"bold"))
        s.map("Treeview", background=[("selected", "#244765")])
        s.configure("TButton", font=("Segoe UI",9,"bold"), padding=8)

    def label(self,parent,text,size=10,color=TEXT,bold=False):
        return tk.Label(parent,text=text,bg=parent.cget("bg"),fg=color,font=("Segoe UI",size,"bold" if bold else "normal"))

    def panel(self,parent):
        return tk.Frame(parent,bg=PANEL,highlightbackground="#20344e",highlightthickness=1)

    def build(self):
        head=tk.Frame(self.root,bg=BG); head.pack(fill="x",padx=22,pady=(18,10))
        self.label(head,"SPIDER-WEB",24,CYAN,True).pack(side="left")
        self.label(head," FIREWALL  /  V2 SECURITY OPERATIONS",11,MUTED,True).pack(side="left",padx=10,pady=(10,0))
        self.state=tk.Label(head,text="● LOCAL DEMO",bg=BG,fg=GREEN,font=("Segoe UI",10,"bold")); self.state.pack(side="right",pady=10)
        bar=tk.Frame(self.root,bg=BG); bar.pack(fill="x",padx=22,pady=5)
        self.cards={}
        for key,desc in [("CRITICAL","Critical alerts"),("HIGH","High risk"),("MEDIUM","Medium risk"),("LOW","Informational")]:
            p=self.panel(bar); p.pack(side="left",fill="x",expand=True,padx=(0,9)); self.cards[key]=self.label(p,"0",22,RED if key=="CRITICAL" else CYAN,True); self.cards[key].pack(anchor="w",padx=14,pady=(10,0)); self.label(p,desc,9,MUTED).pack(anchor="w",padx=14,pady=(0,10))
        body=tk.Frame(self.root,bg=BG); body.pack(fill="both",expand=True,padx=22,pady=12)
        left=self.panel(body); left.pack(side="left",fill="y",padx=(0,12)); left.configure(width=245); left.pack_propagate(False)
        self.label(left,"CONTROL DECK",11,CYAN,True).pack(anchor="w",padx=15,pady=(17,12))
        self.monitor_btn=ttk.Button(left,text="Pause demo monitoring",command=self.toggle); self.monitor_btn.pack(fill="x",padx=14,pady=5)
        ttk.Button(left,text="Generate sample event",command=self.generate).pack(fill="x",padx=14,pady=5)
        ttk.Button(left,text="Verify audit chain",command=self.verify).pack(fill="x",padx=14,pady=5)
        ttk.Button(left,text="Website risk check",command=self.url_check).pack(fill="x",padx=14,pady=5)
        self.label(left,"POLICY PRINCIPLES",10,CYAN,True).pack(anchor="w",padx=15,pady=(24,8))
        for t in ["• Explain every alert", "• Review before action", "• Least-privilege access", "• Keep an audit trail", "• No silent firewall changes"]:
            self.label(left,t,9,MUTED).pack(anchor="w",padx=15,pady=4)
        right=tk.Frame(body,bg=BG); right.pack(side="left",fill="both",expand=True)
        top=self.panel(right); top.pack(fill="x",pady=(0,10))
        self.label(top,"THREAT ACTIVITY & EVENT INTELLIGENCE",11,CYAN,True).pack(anchor="w",padx=14,pady=(12,8))
        cols=("id","time","category","severity","title","status")
        self.table=ttk.Treeview(top,columns=cols,show="headings",height=11)
        widths={"id":48,"time":155,"category":115,"severity":85,"title":370,"status":90}
        for c in cols: self.table.heading(c,text=c.upper()); self.table.column(c,width=widths[c],anchor="w")
        self.table.pack(fill="x",padx=12,pady=(0,12)); self.table.bind("<<TreeviewSelect>>",self.detail)
        low=tk.Frame(right,bg=BG); low.pack(fill="both",expand=True)
        p=self.panel(low); p.pack(fill="both",expand=True)
        self.label(p,"EXPLAINABLE SECURITY ANALYSIS",10,CYAN,True).pack(anchor="w",padx=14,pady=(12,5))
        self.details=tk.Text(p,height=7,bg=PANEL,fg=TEXT,insertbackground=TEXT,relief="flat",wrap="word",font=("Consolas",9))
        self.details.pack(fill="both",expand=True,padx=14,pady=(0,12)); self.details.insert("1.0","Select an event to inspect its evidence, severity and recommended safe next step."); self.details.configure(state="disabled")
        foot=tk.Label(self.root,text="PROTOTYPE NOTICE: synthetic events only • no packet inspection • no real blocking • no Windows/Android firewall changes",bg=BG,fg=AMBER,font=("Segoe UI",8)); foot.pack(pady=(0,12))

    def refresh(self):
        for i in self.table.get_children(): self.table.delete(i)
        rows=self.store.rows()
        self.counts={"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0}
        for r in rows:
            id,ts,cat,sev,title,detail,status,digest=r
            if sev in self.counts: self.counts[sev]+=1
            self.table.insert("","end",values=(id,ts[11:19],cat,sev,title,status),tags=(sev,))
        for k,v in self.counts.items(): self.cards[k].configure(text=str(v))
        self.table.tag_configure("CRITICAL",foreground=RED); self.table.tag_configure("HIGH",foreground=AMBER); self.table.tag_configure("MEDIUM",foreground=CYAN); self.table.tag_configure("LOW",foreground=GREEN)

    def detail(self,_=None):
        sel=self.table.selection()
        if not sel:return
        eid=int(self.table.item(sel[0],"values")[0]); row=next((r for r in self.store.rows() if r[0]==eid),None)
        if not row:return
        _,ts,cat,sev,title,detail,status,digest=row
        advice={"CRITICAL":"Treat as a priority for human review. Confirm the source using trusted device security tools.","HIGH":"Review the evidence and verify whether the activity is expected before taking action.","MEDIUM":"Monitor for repetition and compare with known legitimate activity.","LOW":"No immediate action indicated; retain the audit record."}.get(sev,"Review manually.")
        content=f"EVENT #{eid}\nTime (UTC): {ts}\nCategory: {cat}\nSeverity: {sev}\nStatus: {status}\n\nFinding:\n{title}\n\nEvidence / explanation:\n{detail}\n\nSuggested next step:\n{advice}\n\nAudit SHA-256: {digest}"
        self.details.configure(state="normal"); self.details.delete("1.0","end"); self.details.insert("1.0",content); self.details.configure(state="disabled")

    def toggle(self):
        self.monitor=not self.monitor; self.monitor_btn.configure(text="Pause demo monitoring" if self.monitor else "Resume demo monitoring")
        self.state.configure(text="● LOCAL DEMO ACTIVE" if self.monitor else "● DEMO PAUSED",fg=GREEN if self.monitor else AMBER)
        self.store.add("SYSTEM","INFO","Demo monitoring state changed",f"Monitoring is now {'enabled' if self.monitor else 'paused'}. No operating-system monitoring is started.","INFO"); self.refresh()

    def generate(self):
        if not self.monitor: messagebox.showinfo("Monitoring paused","Resume demo monitoring first."); return
        samples=[("WEB","MEDIUM","Unusual redirect pattern (sample)","Synthetic example: a URL redirects through multiple unrelated domains. Verify the final destination before entering information."),("IDENTITY","HIGH","Repeated sign-in failures (sample)","Synthetic example: several failed sign-in events occurred in a short interval. Confirm account activity through the service's official security page."),("DEVICE","LOW","New application observed (sample)","Synthetic example: an unfamiliar application name was added to the demo inventory. Verify its publisher and installation source."),("NETWORK","HIGH","Unexpected outbound volume (sample)","Synthetic example: outbound transfer volume exceeded a demonstration threshold. Check which application initiated the transfer using trusted system tools."),("POLICY","MEDIUM","Permission request needs review","Synthetic example: an application requests access beyond its stated purpose. Apply least privilege after reviewing the request.")]
        cat,sev,title,detail=random.choice(samples); self.store.add(cat,sev,title,detail); self.refresh()

    def verify(self):
        ok,n=self.store.verify(); messagebox.showinfo("Audit verification",f"Checked {n} records.\n"+("Hash chain is consistent." if ok else "Integrity mismatch detected. Review the audit database."))

    def url_check(self):
        win=tk.Toplevel(self.root); win.title("Offline website risk assessment"); win.configure(bg=BG); win.geometry("560x300"); win.transient(self.root)
        self.label(win,"ENTER A WEBSITE ADDRESS",11,CYAN,True).pack(anchor="w",padx=20,pady=(20,8))
        ent=tk.Entry(win,bg=PANEL,fg=TEXT,insertbackground=TEXT,relief="flat",font=("Segoe UI",11)); ent.pack(fill="x",padx=20,ipady=9)
        out=tk.Text(win,height=7,bg=PANEL,fg=TEXT,relief="flat",wrap="word"); out.pack(fill="both",expand=True,padx=20,pady=15)
        def assess():
            raw=ent.get().strip(); candidate=raw if "://" in raw else "https://"+raw
            try: u=urlparse(candidate); host=u.hostname or ""; scheme=u.scheme.lower()
            except Exception: host=""; scheme=""
            if not host: result="Unable to parse the address. Enter a valid domain name."
            else:
                flags=[]
                if scheme!="https": flags.append("The address does not use HTTPS.")
                if host.replace(".","").isdigit(): flags.append("The host appears to be an IP address rather than a domain.")
                if host.startswith("xn--") or ".xn--" in host: flags.append("Internationalized/punycode domain: inspect spelling carefully.")
                if "@" in raw: flags.append("The address contains an @ symbol; inspect for deceptive formatting.")
                if len(host)>55: flags.append("Unusually long hostname.")
                result="Address: "+host+"\n\n"+("Potential warning signs:\n• "+"\n• ".join(flags) if flags else "No simple format warning was detected.")+"\n\nThis is an offline heuristic only. It does not query reputation services, inspect page content, or prove a site is safe."
            out.delete("1.0","end"); out.insert("1.0",result)
        ttk.Button(win,text="ASSESS ADDRESS",command=assess).pack(pady=(0,15))

if __name__=="__main__":
    root=tk.Tk(); App(root); root.mainloop()
