"""Research Intelligence Engine service: approved-sample ingestion, deduplication, topic history and claim checks (Phase 3, stage 1)."""
import re

from .common import HEURISTIC, OBSERVED, closed, normalize_text, sha256_hex
from . import research_evidence as evidence
from . import research_ingest as ingest
from .research_db import ResearchDB, ResearchFull

__all__ = ['ResearchService', 'IngestRefused', 'ResearchFull']
IngestRefused = ingest.IngestRefused
_SAFE_SUBJECT = re.compile(r'[^A-Za-z0-9._-]')


class ResearchService:
    def __init__(self, samples_dir, db_path):
        self.samples_dir = samples_dir
        self.db = ResearchDB(db_path)

    # ---- approved list ----
    def approved(self):
        manifest = ingest.load_manifest(self.samples_dir)
        done = {d['doc_id'] for d in self.db.documents()}
        return [{'doc_id': e['doc_id'], 'title': e['title'], 'file': e['file'], 'sha256': e['sha256'], 'ingested': e['doc_id'] in done} for e in manifest.values()]

    # ---- ingestion ----
    def ingest(self, ident):
        """Ingest one approved document. Refusals raise IngestRefused (and are logged as history without the caller's text)."""
        try:
            manifest = ingest.load_manifest(self.samples_dir)
            entry = ingest.entry_for(manifest, ident)
            text = ingest.read_approved(self.samples_dir, entry)
        except IngestRefused as exc:
            self._log_refusal(ident, exc.code)
            raise
        doc_id = entry['doc_id']
        self.db.initialize()
        existing = self.db.document(doc_id)
        if existing:
            return self._result('already_ingested', existing, duplicate_of=doc_id)
        same = self.db.document_by_hash(entry['sha256'])
        if same:
            self._log('duplicate_exact', doc_id, {'duplicate_of': same['doc_id']})
            return closed({'status': 'duplicate_exact', 'doc_id': doc_id, 'duplicate_of': same['doc_id'], 'stored': False,
                           'note': 'Identical content is already ingested, so nothing new was stored and it adds no corroboration.'}, OBSERVED)
        chunks = ingest.chunk_document(doc_id, text)
        for c in chunks:
            c['norm_text'] = normalize_text(c['text'])
        shingle_set = ingest.shingles(' '.join(c['norm_text'] for c in chunks))
        near, similarity = None, None
        for other in self.db.documents():
            theirs = ingest.shingles(' '.join(c['norm_text'] for c in self.db.chunks(other['doc_id'])))
            score = ingest.jaccard(shingle_set, theirs)
            if score >= ingest.NEAR_DUPLICATE_THRESHOLD and (similarity is None or score > similarity):
                near, similarity = (other['near_dup_of'] or other['doc_id']), round(score, 3)
        topic = ingest.classify_topic(text)
        doc = {'doc_id': doc_id, 'title': entry['title'], 'file': entry['file'], 'doc_sha256': entry['sha256'],
               'norm_sha256': sha256_hex(normalize_text(text)), 'topic': topic['topic'], 'topic_score': topic['score'],
               'topic_confidence': topic['confidence'], 'topic_matched': topic['matched'], 'near_dup_of': near, 'near_dup_similarity': similarity,
               'n_lines': len(text.split('\n'))}
        self.db.add_document(doc, chunks)
        self._log('ingested', doc_id, {'chunks': len(chunks), 'topic': topic['topic'], 'near_duplicate_of': near})
        return self._result('ingested_near_duplicate' if near else 'ingested', self.db.document(doc_id), topic=topic)

    def ingest_all(self):
        out = []
        for item in self.approved():
            try:
                out.append(self.ingest(item['doc_id']))
            except IngestRefused as exc:
                out.append(closed({'status': 'refused', 'doc_id': item['doc_id'], 'code': exc.code, 'message': exc.message}, OBSERVED))
        return out

    def _result(self, status, doc, duplicate_of=None, topic=None):
        topic = topic or {'topic': doc['topic'], 'score': doc['topic_score'], 'confidence': doc['topic_confidence'], 'matched': doc['topic_matched'],
                          'method': ingest.TOPIC_METHOD, 'label': HEURISTIC}
        return closed({'status': status, 'doc_id': doc['doc_id'], 'stored': True, 'chunks': doc['n_chunks'], 'doc_sha256': doc['doc_sha256'],
                       'near_duplicate_of': doc['near_dup_of'], 'similarity': doc['near_dup_similarity'],
                       'chunk_overlap': self.db.chunk_overlap(doc['doc_id']), 'topic': topic, 'duplicate_of': duplicate_of,
                       'note': ('Near-duplicate documents are stored but count as one independent source.' if doc['near_dup_of'] else '')}, OBSERVED)

    def _log_refusal(self, ident, code):
        """Record a refusal only for a document the manifest names, once per reason. Arbitrary caller text is never stored, so a page cannot fill the history with junk."""
        try:
            known = {e['doc_id'] for e in ingest.load_manifest(self.samples_dir).values()}
        except IngestRefused:
            return
        if isinstance(ident, str) and ident in known and not (self.db.exists() and self.db.has_history('refused', ident, {'code': code})):
            self._log('refused', ident, {'code': code})

    def _log(self, event, subject, detail):
        try:
            self.db.initialize()
            self.db.add_history(event, subject, detail)
        except ResearchFull:
            pass  # a full history never blocks the operation; nothing is deleted

    # ---- claim checks ----
    def check_claims(self, claims, record=True):
        corpus = evidence.build_corpus(self.db.documents(), self.db.chunks())
        summary, results = evidence.summarize(claims, corpus)
        summary['documents_searched'] = len({r['doc_id'] for r in corpus})
        if not corpus:
            summary['notice'] = 'No documents are ingested yet, so every claim is Unsupported. Ingest an approved sample first.'
        if record:
            self.db.initialize()
            summary['id'] = self.db.add_summary(summary, results)
            self._log('claims_checked', 'summary-%d' % summary['id'], {'claims': len(results), 'facts': len(summary['facts'])})
        return summary

    # ---- viewers ----
    def document_view(self, doc_id):
        doc = self.db.document(doc_id)
        if not doc:
            return None
        chunks = [{k: c[k] for k in ('chunk_id', 'section', 'line_start', 'line_end', 'text', 'chunk_sha256')} for c in self.db.chunks(doc_id)]
        return closed({'document': doc, 'chunks': chunks, 'chunk_overlap': self.db.chunk_overlap(doc_id), 'source_label': OBSERVED,
                       'topic_label': HEURISTIC}, OBSERVED)

    def overview(self):
        docs = self.db.documents()
        return closed({
            'approved': self.approved() if self._manifest_ok() else [],
            'documents': [{k: d[k] for k in ('doc_id', 'title', 'topic', 'topic_confidence', 'near_dup_of', 'n_chunks', 'ingested_at')} for d in docs],
            'topics': self.db.topic_history(), 'recent_history': self.db.history(20), 'recent_summaries': self.db.summaries(10),
            'schema_version': self.db.schema_version(),
            'labels': {'documents': OBSERVED, 'topics': HEURISTIC, 'claim_checks': HEURISTIC},
        }, OBSERVED)

    def _manifest_ok(self):
        try:
            ingest.load_manifest(self.samples_dir)
            return True
        except IngestRefused:
            return False