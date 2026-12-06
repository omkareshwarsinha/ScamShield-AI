import React, { useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import { analyze } from '../api';
import type { AnalysisReport, InputType } from '../types';
import { Icons } from '../components/Layout';
import { RiskReport } from '../components/RiskReport';

const typeMeta: { key: InputType; label: string; icon: keyof typeof Icons; desc: string }[] = [
  { key: 'url', label: 'URL', icon: 'link', desc: 'Check a suspicious link or website address.' },
  { key: 'message', label: 'Message', icon: 'message', desc: 'Paste an SMS, chat, or social media message.' },
  { key: 'email', label: 'Email', icon: 'mail', desc: 'Review sender, subject, and email body.' },
  { key: 'offer', label: 'Offer / Ad', icon: 'tag', desc: 'Evaluate a promotion, deal, or investment pitch.' },
  { key: 'screenshot', label: 'Screenshot', icon: 'image', desc: 'Extract text from an image and analyze it.' },
];

export function AnalyzePage() {
  const [sp] = useSearchParams();
  const navigate = useNavigate();
  const initial = (sp.get('type') as InputType) || 'url';
  const [type, setType] = useState<InputType>(typeMeta.some(t => t.key === initial) ? initial : 'url');
  const [url, setUrl] = useState('');
  const [text, setText] = useState('');
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [attachments, setAttachments] = useState<{name:string; size:number; type:string}[]>([]);
  const [attInput, setAttInput] = useState('');

  // screenshot
  const [imageFile, setImageFile] = useState<File | null>(null);
  const [imagePreview, setImagePreview] = useState<string | null>(null);
  const [extractedText, setExtractedText] = useState('');
  const [ocrStatus, setOcrStatus] = useState<'idle'|'running'|'done'|'error'>('idle');
  const [ocrProgress, setOcrProgress] = useState(0);
  const [ocrMessage, setOcrMessage] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<(AnalysisReport & { id?: string; createdAt?: string }) | null>(null);

  useEffect(() => {
    const t = sp.get('type') as InputType;
    if (t && typeMeta.some(x => x.key === t)) setType(t);
  }, [sp]);

  useEffect(() => {
    return () => { if (imagePreview) URL.revokeObjectURL(imagePreview); };
  }, [imagePreview]);

  const canSubmit = useMemo(() => {
    if (loading) return false;
    if (type === 'url') return url.trim().length > 0;
    if (type === 'message') return text.trim().length > 0;
    if (type === 'offer') return text.trim().length > 0;
    if (type === 'email') return (sender+subject+body).trim().length > 0;
    if (type === 'screenshot') return extractedText.trim().length > 0;
    return false;
  }, [type, url, text, sender, subject, body, extractedText, loading]);

  const resetResult = () => { setResult(null); setError(''); };

  const onPickImage = async (file: File | null) => {
    setError('');
    if (imagePreview) URL.revokeObjectURL(imagePreview);
    setImageFile(file);
    setExtractedText('');
    setOcrStatus('idle');
    setOcrProgress(0);
    setOcrMessage('');
    setResult(null);
    if (!file) { setImagePreview(null); return; }
    const allowed = ['image/png','image/jpeg','image/jpg','image/webp','image/bmp','image/gif'];
    if (!allowed.includes(file.type)) {
      setImagePreview(null); setImageFile(null);
      setError('Unsupported image type. Please upload a PNG, JPG, WEBP, BMP, or GIF screenshot.');
      return;
    }
    if (file.size > 8 * 1024 * 1024) {
      setImagePreview(null); setImageFile(null);
      setError('Image is too large (max 8 MB). Please upload a smaller screenshot.');
      return;
    }
    const preview = URL.createObjectURL(file);
    setImagePreview(preview);
    await runOcr(file);
  };

  const runOcr = async (file: File) => {
    setOcrStatus('running');
    setOcrProgress(0);
    setOcrMessage('Loading OCR engine...');
    try {
      const Tesseract = await import('tesseract.js');
      const result = await Tesseract.recognize(file, 'eng', {
        logger: (m: any) => {
          if (m.status) setOcrMessage(m.status.replace(/_/g, ' '));
          if (typeof m.progress === 'number') setOcrProgress(Math.round(m.progress * 100));
        }
      });
      const textOut = (result?.data?.text || '').trim();
      setExtractedText(textOut);
      setOcrStatus('done');
      setOcrMessage(textOut ? 'Text extracted. Review it below before analysis.' : 'No readable text was found in this image.');
      if (!textOut) setError('OCR completed but no readable text was found. Try a clearer screenshot or paste the text manually.');
    } catch (e: any) {
      console.error(e);
      setOcrStatus('error');
      setOcrMessage('OCR failed.');
      setError('Could not extract text from the image. You can paste the text manually below. (' + (e?.message || 'OCR error') + ')');
    }
  };

  const addAttachment = () => {
    const name = attInput.trim();
    if (!name) return;
    if (attachments.length >= 20) return;
    setAttachments(prev => [...prev, { name, size: 0, type: '' }]);
    setAttInput('');
  };

  const submit = async () => {
    setError(''); setResult(null);
    // validation
    if (type === 'url' && !url.trim()) return setError('Please enter a URL to analyze.');
    if (type === 'message' && !text.trim()) return setError('Please paste a message to analyze.');
    if (type === 'offer' && !text.trim()) return setError('Please paste an offer or advertisement to analyze.');
    if (type === 'email' && !(sender+subject+body).trim()) return setError('Please provide at least a sender, subject, or email body.');
    if (type === 'screenshot' && !extractedText.trim()) return setError('No extracted text available. Upload a readable screenshot or paste the text manually.');
    if (type === 'url') {
      const v = url.trim();
      if (/\s/.test(v)) return setError('URLs should not contain spaces. Please check the link.');
    }

    setLoading(true);
    try {
      const payload: any = { inputType: type };
      if (type === 'url') payload.url = url.trim();
      if (type === 'message') payload.text = text;
      if (type === 'offer') payload.text = text;
      if (type === 'email') { payload.sender = sender; payload.subject = subject; payload.body = body; payload.text = body; payload.attachments = attachments; }
      if (type === 'screenshot') { payload.extractedText = extractedText; payload.text = extractedText; payload.meta = { fileName: imageFile?.name, fileSize: imageFile?.size, fileType: imageFile?.type }; }
      const r = await analyze(payload);
      setResult(r);
      // also update URL to report view for convenience? keep on page.
    } catch (e: any) {
      setError(e.message || 'Analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  const clearForm = () => {
    setUrl(''); setText(''); setSender(''); setSubject(''); setBody(''); setAttachments([]); setAttInput('');
    setImageFile(null); if (imagePreview) URL.revokeObjectURL(imagePreview); setImagePreview(null);
    setExtractedText(''); setOcrStatus('idle'); setOcrProgress(0); setOcrMessage('');
    setError(''); setResult(null);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <div className="page-kicker">Analysis Workspace</div>
          <h1 className="page-title">Analyze suspicious content</h1>
          <p className="page-desc">Run a multi-signal scam analysis across URLs, messages, emails, offers, and screenshots. Results are evidence-based and explainable.</p>
        </div>
        <div className="header-actions">
          <button className="btn btn-secondary" onClick={clearForm}>Clear</button>
        </div>
      </div>

      <div className="card card-pad" style={{ marginBottom: 20 }}>
        <div className="type-tabs">
          {typeMeta.map(t => (
            <button key={t.key} className={`type-tab ${type === t.key ? 'active' : ''}`} onClick={() => { setType(t.key); setError(''); }}>
              {Icons[t.icon]}
              <span className="tab-label">{t.label}</span>
            </button>
          ))}
        </div>

        <p style={{ margin: '0 0 20px', fontSize: 13, color: 'var(--text-muted)' }}>{typeMeta.find(t=>t.key===type)?.desc}</p>

        {type === 'url' && (
          <div className="field">
            <label className="field-label" htmlFor="url-input">Suspicious URL</label>
            <input id="url-input" className="input mono" placeholder="https://example.com/login/verify" value={url} onChange={e => setUrl(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') submit(); }} />
            <div className="field-hint">Paste the full link. Do not open suspicious links in your browser.</div>
          </div>
        )}

        {type === 'message' && (
          <div className="field">
            <label className="field-label" htmlFor="msg-input">Message content</label>
            <textarea id="msg-input" className="textarea" placeholder="Paste the suspicious SMS, WhatsApp, DM, or chat message here..." value={text} onChange={e => setText(e.target.value)} />
            <div className="field-hint">Include the full message. Do not include real passwords or OTPs.</div>
          </div>
        )}

        {type === 'email' && (
          <div>
            <div className="input-row">
              <div className="field">
                <label className="field-label" htmlFor="sender">Sender (name or email)</label>
                <input id="sender" className="input" placeholder={'"PayPal Support" <support@paypa1-secure.com>'} value={sender} onChange={e => setSender(e.target.value)} />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="subject">Subject</label>
                <input id="subject" className="input" placeholder="Urgent: Verify your account" value={subject} onChange={e => setSubject(e.target.value)} />
              </div>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="body">Email body</label>
              <textarea id="body" className="textarea" placeholder="Paste the email body here..." value={body} onChange={e => setBody(e.target.value)} />
            </div>
            <div className="field" style={{ marginBottom: 0 }}>
              <label className="field-label">Attachment names (optional, metadata only)</label>
              <div style={{ display: 'flex', gap: 8 }}>
                <input className="input" placeholder="e.g. invoice.zip" value={attInput} onChange={e => setAttInput(e.target.value)} onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); addAttachment(); } }} />
                <button type="button" className="btn btn-secondary" onClick={addAttachment}>Add</button>
              </div>
              <div className="field-hint">We check file names/types only. Never upload or execute suspicious attachments.</div>
              {attachments.length > 0 && (
                <div className="chip-row" style={{ marginTop: 10 }}>
                  {attachments.map((a, i) => (
                    <span key={i} className="pill">
                      <span className="mono">{a.name}</span>
                      <button onClick={() => setAttachments(prev => prev.filter((_, idx) => idx !== i))} style={{ color: '#ff9a9a', marginLeft: 4 }}>×</button>
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {type === 'offer' && (
          <div className="field">
            <label className="field-label" htmlFor="offer-input">Offer / advertisement text</label>
            <textarea id="offer-input" className="textarea" placeholder="Paste the offer, ad copy, or investment pitch here..." value={text} onChange={e => setText(e.target.value)} />
            <div className="field-hint">Include claims, payment instructions, contact details, and any links.</div>
          </div>
        )}

        {type === 'screenshot' && (
          <div>
            <div className="field">
              <label className="field-label">Screenshot image</label>
              <input ref={fileRef} type="file" accept="image/png,image/jpeg,image/jpg,image/webp,image/bmp,image/gif" className="sr-only" onChange={e => onPickImage(e.target.files?.[0] || null)} />
              <div className={`upload-zone ${imageFile ? 'has-file' : ''}`} onClick={() => fileRef.current?.click()} onKeyDown={e => { if (e.key === 'Enter') fileRef.current?.click(); }} tabIndex={0} role="button">
                <div className="upload-icon">{Icons.upload}</div>
                <div className="upload-title">{imageFile ? imageFile.name : 'Upload a screenshot'}</div>
                <div className="upload-desc">PNG, JPG, WEBP, BMP, or GIF. Max 8 MB. OCR runs locally in your browser.</div>
                {imagePreview && <img src={imagePreview} alt="Screenshot preview" className="upload-preview" />}
                {imageFile && <div className="file-meta">{(imageFile.size/1024).toFixed(1)} KB · {imageFile.type || 'image'}</div>}
              </div>
            </div>

            {(ocrStatus === 'running' || ocrStatus === 'done' || ocrStatus === 'error') && (
              <div className={`notice ${ocrStatus === 'error' ? 'error' : ocrStatus === 'done' ? 'ok' : 'info'}`} style={{ marginBottom: 16 }}>
                {ocrStatus === 'running' ? `OCR: ${ocrMessage} (${ocrProgress}%)` : ocrMessage}
                {ocrStatus === 'running' && <div className="mini-bar-track" style={{ marginTop: 10 }}><div className="mini-bar-fill" style={{ width: `${ocrProgress}%` }} /></div>}
              </div>
            )}

            <div className="field" style={{ marginBottom: 0 }}>
              <label className="field-label" htmlFor="extracted">Extracted / manual text</label>
              <textarea id="extracted" className="textarea mono" placeholder="Extracted text will appear here. You can also paste or edit it manually..." value={extractedText} onChange={e => setExtractedText(e.target.value)} />
              <div className="field-hint">Review the extracted text before analysis. You can correct OCR mistakes.</div>
            </div>
          </div>
        )}

        {error && <div className="notice error" style={{ marginTop: 16 }}>{error}</div>}

        <div style={{ display: 'flex', gap: 10, marginTop: 20, flexWrap: 'wrap', alignItems: 'center' }}>
          <button className="btn btn-primary" onClick={submit} disabled={!canSubmit || loading}>
            {loading ? <><span className="spinner" style={{ width: 16, height: 16 }} />Analyzing...</> : <>{Icons.analyze}<span>Run Analysis</span></>}
          </button>
          <button className="btn btn-secondary" onClick={clearForm} disabled={loading}>Clear</button>
          <span style={{ fontSize: 12, color: 'var(--text-dim)', marginLeft: 'auto' }}>No passwords, OTPs, or card numbers should be submitted.</span>
        </div>
      </div>

      {result && (
        <div style={{ marginTop: 8 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, marginBottom: 14, flexWrap: 'wrap' }}>
            <div>
              <div className="page-kicker">Analysis Result</div>
              <h2 style={{ margin: 0, fontFamily: 'Space Grotesk, sans-serif', fontSize: 22, letterSpacing: '-0.01em' }}>Security report</h2>
            </div>
            {result.id && <button className="btn btn-secondary btn-sm" onClick={() => navigate(`/report/${result.id}`)}>Open full report page</button>}
          </div>
          <RiskReport report={result} />
        </div>
      )}
    </div>
  );
}
