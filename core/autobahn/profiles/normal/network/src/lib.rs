// Copyright(C) Facebook, Inc. and its affiliates.
mod error;
mod receiver;
mod reliable_sender;
mod simple_sender;
#[path = "../../../../stages.rs"]
pub mod stages;

#[cfg(test)]
#[path = "tests/common.rs"]
pub mod common;

pub use crate::receiver::{MessageHandler, Receiver, Writer};
pub use crate::reliable_sender::{CancelHandler, ReliableSender};
pub use crate::simple_sender::SimpleSender;


/// Opt-in application observation and successful TCP stream IO accounting.
/// This does not replace native protocol, retry, batching or storage services.
pub mod observer {
    use std::{fs::{self, OpenOptions}, io::{self, Write}, path::PathBuf, pin::Pin,
        sync::{Mutex, Once, OnceLock, atomic::{AtomicU64, Ordering}}, task::{Context,Poll}};
    use tokio::{io::{AsyncRead,AsyncWrite,ReadBuf},net::TcpStream};
    static DIRECTORY: OnceLock<Option<PathBuf>>=OnceLock::new();
    static METRICS: Once=Once::new();
    static EVENT_LOCK: Mutex<()>=Mutex::new(());
    static PAYLOAD_LOCK: Mutex<()>=Mutex::new(());
    static WRITTEN: AtomicU64=AtomicU64::new(0);
    static READ: AtomicU64=AtomicU64::new(0);
    static WINDOW_WRITTEN: AtomicU64=AtomicU64::new(0);
    static WINDOW_READ: AtomicU64=AtomicU64::new(0);
    fn parameter(name:&str)->u64 { std::env::var(name).ok().and_then(|v|v.parse().ok()).unwrap_or(0) }
    pub(crate) fn monotonic_ns()->u64 {
        let mut ts=libc::timespec{tv_sec:0,tv_nsec:0};
        assert_eq!(unsafe{libc::clock_gettime(libc::CLOCK_MONOTONIC,&mut ts)},0);
        ts.tv_sec as u64*1_000_000_000+ts.tv_nsec as u64
    }
    pub fn now_us()->u64 {
        monotonic_ns().saturating_sub(parameter("BENCHMARK_EPOCH_NS"))/1000
    }
    fn directory()->Option<&'static PathBuf> {
        let dir=DIRECTORY.get_or_init(||std::env::var_os("BENCHMARK_OBSERVER_DIR").map(|p|{let p=PathBuf::from(p);fs::create_dir_all(&p).expect("observer directory");p})).as_ref();
        if let Some(dir)=dir { METRICS.call_once(|| {let dir=dir.clone();std::thread::Builder::new().name("observer-io".into()).spawn(move||loop{
            let row=format!(r#"{{"observed_us":{},"written_bytes":{},"read_bytes":{},"window_written_bytes":{},"window_read_bytes":{}{}}}"#,now_us(),WRITTEN.load(Ordering::Relaxed),READ.load(Ordering::Relaxed),WINDOW_WRITTEN.load(Ordering::Relaxed),WINDOW_READ.load(Ordering::Relaxed),crate::stages::roles_json());
            fs::write(dir.join("io.tmp"),row).expect("observer IO write");fs::rename(dir.join("io.tmp"),dir.join("io.json")).expect("observer IO publish");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }).expect("observer IO thread");}); }
        dir
    }
    pub fn enabled()->bool {directory().is_some()}
    pub fn hex(bytes:&[u8])->String {bytes.iter().map(|b|format!("{b:02x}")).collect()}
    fn append(name:&str,row:String){let _guard=EVENT_LOCK.lock().unwrap();if let Some(dir)=directory(){let mut file=OpenOptions::new().create(true).append(true).open(dir.join(name)).expect("observer event file");writeln!(file,"{row}").expect("observer event write");}}
    pub fn available(digest:&[u8],payload:&[u8]) {
        if let Some(dir)=directory() {let _guard=PAYLOAD_LOCK.lock().unwrap();let time=now_us();
            let seal=crate::stages::json_us(crate::stages::take_seal(digest));
            let digest=hex(digest);
            if dir.join(format!("batch-{digest}.bin")).exists(){return;}
            fs::write(dir.join(format!("batch-{digest}.tmp")),payload).expect("observer payload write");
            fs::rename(dir.join(format!("batch-{digest}.tmp")),dir.join(format!("batch-{digest}.bin"))).expect("observer payload publish");
            append("available.jsonl",format!(r#"{{"digest":"{digest}","available_us":{time},"sealed_us":{seal}}}"#));
        }
    }
    pub fn slot_header(slot:u64,id:&[u8],parent:&[u8],author:&[u8],height:u64,batches:Vec<String>){if enabled(){append("slots.jsonl",format!(r#"{{"event":"header","slot":{slot},"height":{height},"author":"{}","header_id":"{}","parent_id":"{}","ordered_us":{},"batches":[{}]}}"#,hex(author),hex(id),hex(parent),now_us(),batches.iter().map(|s|format!("\"{s}\"")).collect::<Vec<_>>().join(",")));}}
    pub fn complete_slot(slot:u64) {
        if enabled() {
            let (proposal, commit) = crate::stages::take_slot(slot);
            append("slots.jsonl",format!(r#"{{"event":"complete","slot":{slot},"ordered_us":{},"accepted_us":{},"committed_us":{}}}"#,
                now_us(), crate::stages::json_us(proposal), crate::stages::json_us(commit)));
        }
    }
    fn count(n:usize,write:bool){let (total,window)=if write{(&WRITTEN,&WINDOW_WRITTEN)}else{(&READ,&WINDOW_READ)};total.fetch_add(n as u64,Ordering::Relaxed);
        if enabled(){let now=now_us();let start=parameter("BENCHMARK_WARMUP_US");if now>0 && now>=start && now<start+parameter("BENCHMARK_DURATION_US"){window.fetch_add(n as u64,Ordering::Relaxed);}}
    }
    pub struct CountedStream(pub TcpStream);
    impl AsyncRead for CountedStream {fn poll_read(mut self:Pin<&mut Self>,cx:&mut Context<'_>,buf:&mut ReadBuf<'_>)->Poll<io::Result<()>> {let before=buf.filled().len();let result=Pin::new(&mut self.0).poll_read(cx,buf);if let Poll::Ready(Ok(()))=&result{count(buf.filled().len()-before,false);}result}}
    impl AsyncWrite for CountedStream {
        fn poll_write(mut self:Pin<&mut Self>,cx:&mut Context<'_>,buf:&[u8])->Poll<io::Result<usize>>{let result=Pin::new(&mut self.0).poll_write(cx,buf);if let Poll::Ready(Ok(n))=&result{count(*n,true);}result}
        fn poll_write_vectored(mut self:Pin<&mut Self>,cx:&mut Context<'_>,bufs:&[io::IoSlice<'_>])->Poll<io::Result<usize>>{let result=Pin::new(&mut self.0).poll_write_vectored(cx,bufs);if let Poll::Ready(Ok(n))=&result{count(*n,true);}result}
        fn is_write_vectored(&self)->bool{self.0.is_write_vectored()}
        fn poll_flush(mut self:Pin<&mut Self>,cx:&mut Context<'_>)->Poll<io::Result<()>>{Pin::new(&mut self.0).poll_flush(cx)}
        fn poll_shutdown(mut self:Pin<&mut Self>,cx:&mut Context<'_>)->Poll<io::Result<()>>{Pin::new(&mut self.0).poll_shutdown(cx)}
    }
}

pub mod benchmark_fault {
// Copied verbatim into each native transport module. Only a configured faulty
// sender invokes this on native payload/publication units. It does not edit data,
// quorum predicates, honest custody, or native request/recovery algorithms.
use std::{collections::HashSet, fs, io::Write, os::raw::{c_int,c_long}, path::PathBuf,
    sync::{Mutex,OnceLock}};
#[repr(C)] struct Timespec { tv_sec:c_long, tv_nsec:c_long }
extern "C" { fn clock_gettime(id:c_int, time:*mut Timespec)->c_int; }
#[cfg(target_os="linux")] const CLOCK:c_int=1;
#[cfg(target_os="macos")] const CLOCK:c_int=6;
pub fn monotonic_ns()->u64 { let mut ts=Timespec{tv_sec:0,tv_nsec:0};assert_eq!(unsafe{clock_gettime(CLOCK,&mut ts)},0);ts.tv_sec as u64*1_000_000_000+ts.tv_nsec as u64 }
struct Config { control:PathBuf, log:PathBuf, allowed:HashSet<String>, repair:bool }
static CONFIG:OnceLock<Option<Config>>=OnceLock::new();
static INTERVAL:OnceLock<(u64,u64)>=OnceLock::new();
static LOG:Mutex<()>=Mutex::new(());
pub fn permit(kind:&str, peer:&str, bytes:usize)->bool {
    let config=CONFIG.get_or_init(|| Some(Config {
        control:PathBuf::from(std::env::var_os("BENCHMARK_FAULT_CONTROL")?),
        log:PathBuf::from(std::env::var_os("BENCHMARK_FAULT_LOG")?),
        allowed:std::env::var("BENCHMARK_FAULT_ALLOWED").unwrap_or_default().split(',').filter(|x|!x.is_empty()).map(str::to_owned).collect(),
        repair:std::env::var("BENCHMARK_FAULT_REPAIR").as_deref()==Ok("1"),
    }));
    let Some(config)=config else{return true};
    if kind=="payload_repair" && !config.repair {return true}
    if INTERVAL.get().is_none() {
        match fs::read_to_string(&config.control) {
            Ok(text)=>{let values:Vec<u64>=text.split_whitespace().map(|x|x.parse().expect("invalid benchmark fault time")).collect();assert_eq!(values.len(),2);assert!(values[0]<values[1]);let _=INTERVAL.set((values[0],values[1]));},
            Err(error) if error.kind()==std::io::ErrorKind::NotFound=>return true,
            Err(error)=>panic!("read benchmark fault interval: {}",error),
        }
    }
    let (start,end)=*INTERVAL.get().unwrap();let now=monotonic_ns();
    if now<start || now>=end || config.allowed.contains(peer) {return true}
    let _guard=LOG.lock().unwrap();let mut file=fs::OpenOptions::new().create(true).append(true).open(&config.log).expect("open omission log");
    writeln!(file,"{{\"kind\":\"{}\",\"peer\":\"{}\",\"serialized_bytes_omitted\":{},\"monotonic_ns\":{}}}",kind,peer,bytes,now).expect("write omission log");
    false
}

}
