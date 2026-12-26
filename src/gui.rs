use eframe::egui;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread,
    time::Duration,
};
enum Event {
    Progress(usize),
    Done(Result<repocleanroom::Report, String>),
}
struct App {
    root: String,
    out: String,
    query: String,
    status: String,
    result: Option<repocleanroom::Report>,
    worker: Option<mpsc::Receiver<Event>>,
    cancel: Arc<AtomicBool>,
}
pub fn run(root: Option<PathBuf>) -> eframe::Result {
    eframe::run_native(
        "RepoCleanroom",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default().with_inner_size([1000., 700.]),
            ..Default::default()
        },
        Box::new(move |_| {
            Ok(Box::new(App {
                root: root
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                out: String::new(),
                query: String::new(),
                status: "Ready".into(),
                result: None,
                worker: None,
                cancel: Arc::new(AtomicBool::new(false)),
            }))
        }),
    )
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        let mut done = None;
        if let Some(rx) = &self.worker {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    Event::Progress(n) => self.status = format!("{n} entries inspected"),
                    Event::Done(r) => done = Some(r),
                }
            }
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if let Some(r) = done {
            self.worker = None;
            match r {
                Ok(r) => {
                    self.status = format!(
                        "{} text files • {} review signals • {} retained{}",
                        r.scanned_files,
                        r.total_findings,
                        r.findings.len(),
                        if r.truncated
                            || r.cancelled
                            || r.findings_truncated
                            || r.skipped_unreadable > 0
                            || r.skipped_large > 0
                        {
                            " • INCOMPLETE"
                        } else {
                            ""
                        }
                    );
                    self.result = Some(r)
                }
                Err(e) => self.status = e,
            }
        }
        egui::CentralPanel::default().show(ctx,|ui|{
   ui.heading("RepoCleanroom");ui.label("WORKING-TREE PREFLIGHT / CATEGORY ONLY / NO RAW SECRETS");ui.separator();
   ui.horizontal(|ui|{ui.label("Local working-tree path");ui.add_enabled(self.worker.is_none(),egui::TextEdit::singleline(&mut self.root).desired_width(580.));});
   ui.horizontal(|ui|{if ui.add_enabled(self.worker.is_none()&&!self.root.is_empty(),egui::Button::new("Review")).clicked(){self.result=None;self.status="Scanning…".into();let(tx,rx)=mpsc::channel();self.worker=Some(rx);self.cancel=Arc::new(AtomicBool::new(false));let c=self.cancel.clone();let root=PathBuf::from(&self.root);thread::spawn(move||{let r=repocleanroom::scan(&root,Default::default(),&c,|n|{let _=tx.send(Event::Progress(n));});let _=tx.send(Event::Done(r));});}if ui.add_enabled(self.worker.is_some(),egui::Button::new("Cancel")).clicked(){self.cancel.store(true,Ordering::Relaxed);self.status="Cancelling…".into();}ui.label(&self.status);});
   ui.horizontal(|ui|{ui.label("Category/path filter");ui.text_edit_singleline(&mut self.query);ui.label("New JSON report");ui.text_edit_singleline(&mut self.out);if ui.add_enabled(self.result.is_some()&&!self.out.is_empty(),egui::Button::new("Export redacted")).clicked(){self.status=repocleanroom::save(&PathBuf::from(&self.out),self.result.as_ref().unwrap()).map(|_|"Saved new report".into()).unwrap_or_else(|e|e);}});
   ui.separator();
   if let Some(r)=&self.result{ui.label(format!("Excluded sensitive {} | history {} | dependencies {} | links {} | unreadable {} | large {}",r.skipped_sensitive,r.skipped_history,r.skipped_dependencies,r.skipped_links,r.skipped_unreadable,r.skipped_large));let q=self.query.to_lowercase();let rows=r.findings.iter().filter(|x|q.is_empty()||x.category.to_lowercase().contains(&q)||x.file.to_lowercase().contains(&q)).collect::<Vec<_>>();egui::ScrollArea::both().show_rows(ui,25.,rows.len(),|ui,range|{for i in range{let x=rows[i];ui.horizontal(|ui|{ui.monospace(&x.file);ui.label(x.line.map(|n|n.to_string()).unwrap_or("metadata".into()));ui.strong(&x.category);});}});}
   ui.separator();ui.label("No Git history, upload or cleanup. Patterns are review signals; a clean report is not permission to publish.");
  });
    }
}
