import React, { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import cytoscape from 'cytoscape'
import {
  BarChart, Bar, CartesianGrid, LineChart, Line, PieChart, Pie, Cell,
  ResponsiveContainer, Tooltip, XAxis, YAxis
} from 'recharts'
import { Activity, AlertTriangle, CheckCircle2, Download, ExternalLink,
  FileText, Globe2, LoaderCircle, LockKeyhole, Search, ShieldAlert,
  ShieldCheck, UserRound, Upload, Image as ImageIcon, QrCode,
  Building2, ClipboardCheck, Users } from 'lucide-react'
import jsQR from 'jsqr'
import api, { downloadReport } from './services/api'

export function LoginPage() {
  const navigate = useNavigate()
  const [mode, setMode] = useState('login')
  const [form, setForm] = useState({ name: '', email: '', password: '' })
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const submit = async (e) => {
    e.prevent.preventDefault()
  }
  // Button-driven login also works as a first-run local fallback.
  const submitLocal = async (e) => {
    e.preventDefault(); setBusy(true); setError('')
    try {
      const endpoint = mode === 'login' ? '/api/auth/login' : '/api/auth/register'
      const payload = mode === 'login'
        ? { email: form.email, password: form.password }
        : form
      const { data } = await api.post(endpoint, payload)
      localStorage.setItem('scamnex_token', data.access_token)
      localStorage.setItem('scamnex_user', JSON.stringify(data.user))
      navigate('/dashboard')
    } catch (err) {
      setError(err.response?.data?.detail || 'Unable to connect to the SCAMNEX API.')
    } finally { setBusy(false) }
  }
  return (
    <div className="login-page">
      <div className="login-visual">
        <div className="login-brand"><ShieldCheck size={28} /><b>SCAMNEX</b></div>
        <div>
          <p className="eyebrow">SCAM CAMPAIGN INTELLIGENCE</p>
          <h1>Detect deception.<br/><span>Protect every channel.</span></h1>
          <p>Correlate URLs, messages, brands and indicators into explainable campaign intelligence.</p>
        </div>
        <div className="login-metrics"><div><strong>Cross-channel</strong><span>Correlation</span></div><div><strong>Evidence</strong><span>Grounded</span></div><div><strong>Analyst</strong><span>Control</span></div></div>
      </div>
      <form className="login-card" onSubmit={submitLocal}>
        <div className="login-icon"><LockKeyhole size={22} /></div>
        <h2>{mode === 'login' ? 'Welcome back' : 'Create analyst account'}</h2>
        <p>{mode === 'login' ? 'Sign in to your intelligence workspace.' : 'Register a secure workspace account.'}</p>
        {mode === 'register' && <label>Full name<input required minLength="2" value={form.name} onChange={e => setForm({...form,name:e.target.value})} placeholder="Alex Morgan" /></label>}
        <label>Email address<input required type="email" value={form.email} onChange={e => setForm({...form,email:e.target.value})} placeholder="analyst@scamnex.local" /></label>
        <label>Password<input required minLength="8" type="password" value={form.password} onChange={e => setForm({...form,password:e.target.value})} placeholder="••••••••" /></label>
        {error && <div className="form-error">{error}</div>}
        <button className="primary-btn" disabled={busy}>{busy ? <LoaderCircle className="spin" size={17}/> : <ShieldCheck size={17}/>} {mode === 'login' ? 'Sign in securely' : 'Create account'}</button>
        <button type="button" className="text-btn" onClick={() => {setMode(mode === 'login' ? 'register':'login');setError('')}}>{mode === 'login' ? 'New analyst? Create account' : 'Already registered? Sign in'}</button>
      </form>
    </div>
  )
}

function PageHead({ eyebrow, title, subtitle, action }) {
  return <div className="page-head"><div><p className="eyebrow">{eyebrow}</p><h1>{title}</h1>{subtitle && <p>{subtitle}</p>}</div>{action}</div>
}

function StatusBadge({ value }) {
  const cls = String(value || '').toLowerCase().replaceAll(' ', '-')
  return <span className={`status-badge ${cls}`}>{value || 'Unknown'}</span>
}

function requestReportDownload(analysisId) {
  downloadReport(analysisId).catch(error => {
    window.alert(error.response?.data?.detail || error.message || 'PDF report could not be downloaded.')
  })
}

function AnimatedNumber({ value }) {
  const target = Number(value) || 0
  const [displayValue, setDisplayValue] = useState(target)
  useEffect(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      setDisplayValue(target)
      return undefined
    }
    let frame
    let startedAt
    const duration = 850
    const animate = timestamp => {
      if (startedAt === undefined) startedAt = timestamp
      const progress = Math.min((timestamp - startedAt) / duration, 1)
      const eased = 1 - (1 - progress) ** 3
      setDisplayValue(Math.round(target * eased))
      if (progress < 1) frame = requestAnimationFrame(animate)
    }
    frame = requestAnimationFrame(animate)
    return () => cancelAnimationFrame(frame)
  }, [target])
  return <>{new Intl.NumberFormat().format(displayValue)}</>
}

export function Dashboard() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  useEffect(() => { api.get('/api/dashboard').then(r=>setData(r.data)).catch(e=>setError(e.message)) }, [])
  const chartColors = ['#2dd4bf','#8b5cf6','#f59e0b','#64748b']
  return <>
    <PageHead eyebrow="Security overview" title="Threat Operations" subtitle="Live intelligence from submitted investigations and available evidence." />
    {error && <div className="form-error">{error}</div>}
    <div className="metric-grid">
      {[
        ['Total analyses', data?.total ?? 0, 'All investigations'],
        ['Known malicious', data?.known_malicious ?? 0, 'Verified or feed-listed'],
        ['Suspicious', data?.suspicious ?? 0, 'Requires review'],
        ['Possible campaigns', data?.campaigns ?? 0, 'Correlated incidents'],
      ].map(([label,value,note],i)=><div className="metric-card" key={label}><div className={`metric-icon tone-${i}`}><Activity size={20}/></div><div><span>{label}</span><strong><AnimatedNumber value={value}/></strong><small>{note}</small></div></div>)}
    </div>
    <div className="dashboard-grid">
      <section className="panel chart-panel">
        <div className="panel-head"><div><span>Threat distribution</span><small>Verdict categories</small></div></div>
        <div className="chart-wrap">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart><Pie data={data?.threat_distribution || []} dataKey="value" nameKey="name" innerRadius={58} outerRadius={82} paddingAngle={3}>{(data?.threat_distribution||[]).map((_,i)=><Cell key={i} fill={chartColors[i%chartColors.length]}/>)}</Pie><Tooltip/></PieChart>
          </ResponsiveContainer>
        </div>
      </section>
      <section className="panel chart-panel">
        <div className="panel-head"><div><span>Campaign activity</span><small>Campaign creation over time</small></div></div>
        <div className="chart-wrap">
          <ResponsiveContainer width="100%" height="100%"><LineChart data={data?.campaign_activity || []}><CartesianGrid stroke="#1d3348" strokeDasharray="4 4"/><XAxis dataKey="date" stroke="#6f8499"/><YAxis allowDecimals={false} stroke="#6f8499"/><Tooltip/><Line type="monotone" dataKey="campaigns" stroke="#22d3ee" strokeWidth={2} dot={{r:3}}/></LineChart></ResponsiveContainer>
        </div>
      </section>
      <section className="panel recent-panel">
        <div className="panel-head"><div><span>Recent investigations</span><small>Latest analyst submissions</small></div></div>
        <div className="table-wrap"><table><thead><tr><th>ID</th><th>Indicator</th><th>Verdict</th><th>Risk</th><th>Status</th></tr></thead><tbody>
          {(data?.recent||[]).map(r=> <tr key={r.id}><td>SCX-{String(r.id).padStart(6,'0')}</td><td className="mono">{r.submitted_content.slice(0,54)}{r.submitted_content.length>54?'…':''}</td><td><StatusBadge value={r.result_category}/></td><td>{r.risk_category}</td><td>{r.reviewer_status}</td></tr>)}
          {!data?.recent?.length && <tr><td colSpan="5" className="empty">No investigations yet.</td></tr>}
        </tbody></table></div>
      </section>
    </div>
  </>
}

export function AnalysisWorkspace({ defaultType='combined' }) {
  const [type,setType]=useState(defaultType)
  const [content,setContent]=useState('')
  const [result,setResult]=useState(null)
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [imagePreview,setImagePreview]=useState('')
  const [imageKind,setImageKind]=useState('')
  const [imageMode,setImageMode]=useState(defaultType==='url'?'qr':'screenshot')
  const [imageName,setImageName]=useState('')
  const [imageStatus,setImageStatus]=useState('')
  useEffect(()=>()=>{if(imagePreview)URL.revokeObjectURL(imagePreview)},[imagePreview])
  const analyzeImageText=async (text,kind,filename,analysisType)=>{
    if(text.length>10000){setError('Image-derived text exceeds the 10,000 character analysis limit. Shorten it before submitting.');return}
    setContent(text);setImageKind(kind);setImageName(filename);setError('');setBusy(true)
    try {
      const {data}=await api.post('/api/analyze',{
        content:text,
        analysis_type:analysisType,
        evidence_metadata:{kind,filename}
      })
      setResult(data)
    } catch(err) {
      setError(err.response?.data?.detail || 'Image-derived analysis could not be completed.')
    } finally {setBusy(false)}
  }
  const uploadImage=async event=>{
    const file=event.target.files?.[0]
    if(!file)return
    event.target.value=''
    if(!['image/png','image/jpeg','image/webp','image/gif','image/bmp'].includes(file.type)){setError('Choose a PNG, JPEG, WebP, GIF or BMP image. SVG and other active formats are not accepted.');return}
    if(file.size>10*1024*1024){setError('Images must be 10 MB or smaller.');return}
    if(imagePreview)URL.revokeObjectURL(imagePreview)
    const preview=URL.createObjectURL(file)
    setImagePreview(preview);setImageName(file.name);setImageKind(imageMode==='qr'?'qr_image':'screenshot');setContent('');setError('');setResult(null)
    const image=new window.Image()
    image.src=preview
    try {
      await image.decode()
      if(image.naturalWidth*image.naturalHeight>25000000)throw new Error('Image dimensions exceed the local processing limit.')
      if(imageMode==='qr'){
        const canvas=document.createElement('canvas')
        canvas.width=image.naturalWidth
        canvas.height=image.naturalHeight
        const context=canvas.getContext('2d',{willReadFrequently:true})
        if(!context)throw new Error('Local image decoding is unavailable in this browser.')
        context.drawImage(image,0,0)
        const pixels=context.getImageData(0,0,canvas.width,canvas.height)
        const decoded=jsQR(pixels.data,pixels.width,pixels.height,{inversionAttempts:'attemptBoth'})?.data.trim()
        if(!decoded)throw new Error('No QR content was detected in this image.')
        const isUrl=/^(https?:\/\/|www\.)/i.test(decoded.trim())
        setImageStatus('QR content decoded locally. The destination has not been opened.')
        await analyzeImageText(decoded,'qr_image',file.name,isUrl?'url':'combined')
        return
      }
      setImageKind('screenshot')
      setImageStatus('Loading the local English OCR model…')
      const {createWorker}=await import('tesseract.js')
      const worker=await createWorker('eng',1,{
        logger:message=>{
          if(message.status==='recognizing text')setImageStatus(`Local OCR progress: ${Math.round(message.progress*100)}%`)
        }
      })
      let extracted
      try {
        const {data}=await worker.recognize(image)
        extracted=data.text.trim()
      } finally {
        await worker.terminate()
      }
      if(!extracted)throw new Error('No visible text was extracted from this screenshot.')
      const elements=[]
      if(/\b(log ?in|sign ?in|password|otp|verification code)\b/i.test(extracted))elements.push('login or credential prompt')
      if(/\b(pay|payment|card|bank|refund|billing|cvv)\b/i.test(extracted))elements.push('payment-related prompt')
      const brandRefs=(await api.get('/api/brands')).data
      const matchedBrands=brandRefs.filter(brand=>extracted.toLowerCase().includes(brand.name.toLowerCase())).map(brand=>brand.name)
      const analyzedText=[
        'Screenshot OCR text:',
        extracted,
        matchedBrands.length?`Recognized trusted-brand names: ${matchedBrands.join(', ')}.`:'',
        elements.length?`Visible elements: ${elements.join(', ')}.`:'',
        'Brand similarity is an indicator only, not proof of impersonation.'
      ].filter(Boolean).join('\n')
      setImageStatus('Text extracted locally. The screenshot was not uploaded. Brand-name matches are indicators; logos are not pixel-classified.')
      await analyzeImageText(analyzedText,'screenshot',file.name,'combined')
    } catch(err) {
      setImageStatus('')
      setError(err.message || 'The image could not be processed locally.')
    }
  }
  const submit=async e=>{
    e.preventDefault();setBusy(true);setError('')
    try { const {data}=await api.post('/api/analyze',{
      content,analysis_type:type,
      evidence_metadata:imageKind?{kind:imageKind,filename:imageName}:{}
    });setResult(data) }
    catch(err){setError(err.response?.data?.detail || 'Analysis could not be completed.')}
    finally{setBusy(false)}
  }
  return <>
    <PageHead eyebrow="Threat analysis" title={defaultType==='url'?'URL Intelligence':defaultType==='message'?'Message Intelligence':'Threat Analysis Workspace'} subtitle="Submit text locally for evidence-aware analysis. Submitted URLs are never opened."/>
    <div className="analysis-layout">
      <form className="panel analyzer" onSubmit={submit}>
        <div className="panel-head"><div><span>{defaultType==='url'?'Suspicious URL':defaultType==='message'?'Suspicious message':'Indicator submission'}</span><small>Preserves the original content</small></div></div>
        {defaultType==='combined' && <div className="segmented">{['combined','url','message','brand'].map(t=><button type="button" key={t} className={type===t?'active':''} onClick={()=>setType(t)}>{t}</button>)}</div>}
        <div className="segmented image-modes"><button type="button" className={imageMode==='qr'?'active':''} onClick={()=>setImageMode('qr')}><QrCode size={13}/> QR code</button><button type="button" className={imageMode==='screenshot'?'active':''} onClick={()=>setImageMode('screenshot')}><ImageIcon size={13}/> Website screenshot</button></div>
        <label className="image-upload"><input type="file" accept="image/*" onChange={uploadImage}/><Upload size={15}/><span>Inspect QR image or website screenshot</span><small>Local image processing · up to 10 MB</small></label>
        {imagePreview&&<div className="image-preview"><img src={imagePreview} alt="Uploaded evidence preview"/><div><strong>{imageName}</strong>{imageStatus&&<small>{imageStatus}</small>}</div></div>}
        <textarea required minLength="3" maxLength="10000" value={content} onChange={e=>setContent(e.target.value)} placeholder={defaultType==='message'?'Paste SMS, email, WhatsApp or Tamil-English text…':'Enter a URL, message or brand claim…'} />
        {error && <div className="form-error">{error}</div>}
        <button className="primary-btn" disabled={busy}>{busy?<LoaderCircle className="spin" size={17}/>:<Search size={17}/>} Run analysis</button>
      </form>
      <section className="panel result-panel">
        <div className="panel-head"><div><span>Analysis result</span><small>Evidence-aware verdict</small></div>{result&&<StatusBadge value={result.risk_category}/>}</div>
        {!result ? <div className="empty-state"><ShieldAlert size={38}/><h3>Awaiting submission</h3><p>Analysis evidence and explanations will appear here.</p></div> :
          <div className="result-body">
            <div className="verdict"><div><span>Result</span><strong>{result.result_category}</strong></div><div><span>Confidence</span><strong>{Math.round(result.model_confidence*100)}%</strong></div></div>
            <h4>Evidence summary</h4>
            <p>{result.evidence_summary}</p>
            <h4>Reasons</h4><ul>{(result.reasons||'').split(' | ').filter(Boolean).map((x,i)=><li key={i}>{x}</li>)}</ul>
            <h4>Recommended actions</h4><ul>{(result.recommendations||'').split(' | ').filter(Boolean).map((x,i)=><li key={i}>{x}</li>)}</ul>
            {result.evidence_records?.length>0&&<><h4>Evidence provenance</h4><ul>{result.evidence_records.map(e=><li key={e.id}>{e.id} · {e.type} · {e.source} · {e.verification_status} · {new Date(e.collected_at).toLocaleString()}</li>)}</ul></>}
            {result.campaign?.name && <div className="campaign-note"><Activity size={16}/> Correlated with <b>{result.campaign.name}</b></div>}
            {result.id && <a className="secondary-btn" href={`${api.defaults.baseURL}/api/reports/${result.id}.pdf`} onClick={event => {event.preventDefault();requestReportDownload(result.id)}}><Download size={16}/> Download PDF</a>}
          </div>}
      </section>
    </div>
  </>
}

export function HistoryPage() {
  const [rows,setRows]=useState([]); const [q,setQ]=useState(''); const [category,setCategory]=useState('')
  const load=()=>api.get('/api/analyses',{params:{q,category}}).then(r=>setRows(r.data)).catch(()=>setRows([]))
  useEffect(()=>{load()},[])
  return <>
    <PageHead eyebrow="Investigations" title="Investigation History" subtitle="Search and filter stored analysis records." action={<button className="secondary-btn" onClick={load}><Search size={16}/> Search</button>}/>
    <div className="filter-bar"><div className="search-box"><Search size={16}/><input value={q} onChange={e=>setQ(e.target.value)} placeholder="Search content or verdict"/></div><select value={category} onChange={e=>setCategory(e.target.value)}><option value="">All categories</option><option>Suspicious</option><option>Known malicious</option><option>Likely legitimate</option><option>Insufficient evidence</option></select></div>
    <section className="panel"><div className="table-wrap"><table><thead><tr><th>ID</th><th>Submitted content</th><th>Verdict</th><th>Risk</th><th>Review</th><th>Created</th><th>Report</th></tr></thead><tbody>{rows.map(r=><tr key={r.id}><td>SCX-{String(r.id).padStart(6,'0')}</td><td className="mono">{r.submitted_content.slice(0,65)}{r.submitted_content.length>65?'…':''}</td><td><StatusBadge value={r.result_category}/></td><td>{r.risk_category}</td><td>{r.reviewer_status}</td><td>{new Date(r.created_at).toLocaleString()}</td><td><a className="table-link" href={`${api.defaults.baseURL}/api/reports/${r.id}.pdf`} aria-label={`Download report for investigation ${r.id}`} onClick={event => {event.preventDefault();requestReportDownload(r.id)}}><Download size={15}/></a></td></tr>)}</tbody></table></div></section>
  </>
}

export function CampaignPage() {
  const [rows,setRows]=useState([])
  useEffect(()=>{api.get('/api/campaigns').then(r=>setRows(r.data)).catch(()=>setRows([]))},[])
  return <>
    <PageHead eyebrow="Cross-channel intelligence" title="Campaign Intelligence" subtitle="Possible campaigns formed only by explainable shared indicators or text similarity."/>
    <div className="card-grid">{rows.map(c=><article className="panel campaign-card" key={c.id}><div className="campaign-top"><div className="campaign-icon"><Activity size={20}/></div><StatusBadge value={`${Math.round(c.confidence*100)}% confidence`}/></div><h3>{c.name}</h3><p>{c.description}</p><div className="campaign-meta"><span>{c.analysis_ids.length} incidents</span><span>First {new Date(c.first_seen).toLocaleDateString()}</span><span>Last {new Date(c.last_seen).toLocaleDateString()}</span></div><h4>Relationship evidence</h4><ul>{c.evidence.slice(0,4).map((e,i)=><li key={i}>{e}</li>)}</ul></article>)}</div>
    {!rows.length&&<section className="panel empty-state"><NetworkIcon/><h3>No campaigns correlated yet</h3><p>Submit at least two related incidents to create a possible campaign.</p></section>}
  </>
}

function NetworkIcon(){return <Activity size={38}/>}

export function GraphPage() {
  const ref=useRef(null)
  const [selected,setSelected]=useState(null)
  useEffect(()=>{
    api.get('/api/graph').then(({data})=>{
      if(!ref.current)return
      const cy=cytoscape({container:ref.current,elements:data.elements,
        style:[
          {selector:'node',style:{'background-color':'#13263a','label':'data(label)','color':'#dbeafe','font-size':'8','text-valign':'bottom','text-margin-y':'7','width':'32','height':'32','border-width':'2','border-color':'#22d3ee'}},
          {selector:'edge',style:{'width':'2','line-color':'#36536b','target-arrow-color':'#36536b','target-arrow-shape':'triangle','curve-style':'bezier','label':'data(label)','color':'#9fb2c4','font-size':'7','text-background-color':'#0b1624','text-background-opacity':1}},
          {selector:'node[type=\"Campaign\"]',style:{'background-color':'#5b21b6','border-color':'#a78bfa','shape':'diamond','width':'44','height':'44'}},
        ],layout:{name:'cose',animate:false,fit:true,padding:40}})
      cy.on('tap','node',evt=>setSelected(evt.target.data()))
      return ()=>cy.destroy()
    }).catch(()=>{})
  },[])
  return <><PageHead eyebrow="Relationship intelligence" title="Threat Relationship Graph" subtitle="Inspect entities and campaign relationships. Select a node for metadata."/><div className="graph-layout"><section className="panel graph-panel"><div ref={ref} className="cytoscape"/></section><aside className="panel inspector"><div className="panel-head"><div><span>Node inspector</span><small>Selected evidence</small></div></div>{selected?<div className="inspector-body"><h3>{selected.label}</h3><dl><dt>Type</dt><dd>{selected.type||'Unknown'}</dd><dt>ID</dt><dd>{selected.id}</dd>{selected.confidence!=null&&<><dt>Confidence</dt><dd>{Math.round(selected.confidence*100)}%</dd></>}</dl></div>:<div className="empty-state small"><Search size={28}/><p>Select a graph node.</p></div>}</aside></div></>
}

export function TimelinePage(){
  const [rows,setRows]=useState([])
  const [drift,setDrift]=useState(null)
  useEffect(()=>{api.get('/api/timeline').then(r=>setRows(r.data)).catch(()=>setRows([]));api.get('/api/temporal/drift').then(r=>setDrift(r.data)).catch(()=>{})},[])
  return <><PageHead eyebrow="Temporal intelligence" title="Campaign Timeline" subtitle="New and active domains observed over time."/><section className="panel drift-panel"><div className="panel-head"><div><span>Feature distribution monitoring</span><small>7-day comparison · no automatic model retraining</small></div><StatusBadge value={drift?.status||'Loading'}/></div><div className="drift-body"><p>{drift?.message||'Loading the organization-scoped drift summary.'}</p>{drift?.alerts?.map((alert,i)=><div className="drift-alert" key={`${alert.feature}-${i}`}><AlertTriangle size={15}/><span><strong>{alert.feature}</strong> changed by up to {Math.round(alert.max_absolute_delta*100)} percentage points.</span></div>)}<div className="performance-monitor"><strong>Time-separated model performance</strong><StatusBadge value={drift?.model_performance?.status||'Loading'}/><p>{drift?.model_performance?.message||'Awaiting research evaluation history.'}</p>{drift?.model_performance?.comparison_count>0&&<small>Macro-F1: {drift.model_performance.earlier_test_macro_f1.toFixed(3)} → {drift.model_performance.latest_test_macro_f1.toFixed(3)} · {drift.model_performance.model_version}</small>}</div><small>{drift?.recommendation}</small><p className="muted-note">Distribution shift is a monitoring signal, not proof of model degradation. Review verified, time-separated test performance before changing a model.</p></div></section><section className="panel timeline-panel"><div className="chart-wrap tall"><ResponsiveContainer width="100%" height="100%"><BarChart data={rows}><CartesianGrid stroke="#1d3348" strokeDasharray="4 4"/><XAxis dataKey="date" stroke="#6f8499"/><YAxis allowDecimals={false} stroke="#6f8499"/><Tooltip/><Bar dataKey="new_domains" fill="#22d3ee" name="New domains"/><Bar dataKey="active_domains" fill="#8b5cf6" name="Active domains"/></BarChart></ResponsiveContainer></div></section></>
}

export function BrandsPage(){
  const [brands,setBrands]=useState([])
  const [name,setName]=useState('');const [domains,setDomains]=useState('');const [category,setCategory]=useState('general');const [error,setError]=useState('')
  const isAdmin=JSON.parse(localStorage.getItem('scamnex_user')||'{}').role==='org_admin'
  const load=()=>api.get('/api/brands').then(r=>setBrands(r.data)).catch(()=>setBrands([]))
  useEffect(()=>{load()},[])
  const saveBrand=async e=>{e.preventDefault();setError('');try{await api.post('/api/brands',{name,official_domains:domains.split(',').map(d=>d.trim()).filter(Boolean),category});setName('');setDomains('');load()}catch(err){setError(err.response?.data?.detail||'Trusted reference could not be saved.')}}
  return <><PageHead eyebrow="Brand protection" title="Brand Impersonation" subtitle="Trusted references are configurable. Visual or text similarity is an indicator, never proof of impersonation."/>{isAdmin&&<form className="panel brand-config" onSubmit={saveBrand}><h3>Add trusted brand reference</h3><label>Brand name<input required value={name} onChange={e=>setName(e.target.value)}/></label><label>Official domains<input required value={domains} onChange={e=>setDomains(e.target.value)} placeholder="example.com, example.org"/></label><label>Category<input value={category} onChange={e=>setCategory(e.target.value)}/></label>{error&&<div className="form-error">{error}</div>}<button className="secondary-btn">Save trusted reference</button></form>}<div className="card-grid brand-grid">{brands.map(b=><article className="panel brand-card" key={b.id}><div className="brand-card-icon"><ShieldCheck size={20}/></div><h3>{b.name}</h3><span>{b.category}</span><h4>Official domains</h4><p>{b.official_domains}</p></article>)}</div></>
}

export function SourcesPage(){
  const [settings,setSettings]=useState(null)
  useEffect(()=>{api.get('/api/settings').then(r=>setSettings(r.data)).catch(()=>setSettings(null))},[])
  return <><PageHead eyebrow="External intelligence" title="Threat Intelligence Sources" subtitle="Connector status and lookup provenance."/><div className="source-grid">{(settings?.feeds||[{name:'URLhaus',configured:true},{name:'PhishTank',configured:false}]).map(s=><article className="panel source-card" key={s.name}><div><Globe2 size={20}/><h3>{s.name}</h3></div><StatusBadge value={s.configured?'Configured':'Needs API configuration'}/><p>{s.name==='URLhaus'?'Public lookup connector for malicious URL reporting.':'API-key protected connector for matching submitted URLs.'}</p></article>)}</div></>
}

export function ReportsPage(){
  const [rows,setRows]=useState([])
  useEffect(()=>{api.get('/api/analyses').then(r=>setRows(r.data)).catch(()=>setRows([]))},[])
  return <><PageHead eyebrow="Evidence package" title="Evidence and Reports" subtitle="Generate auditable PDF reports for investigations."/><section className="panel"><div className="table-wrap"><table><thead><tr><th>Investigation</th><th>Evidence records</th><th>Campaign</th><th>Report</th></tr></thead><tbody>{rows.map(r=><tr key={r.id}><td>SCX-{String(r.id).padStart(6,'0')}</td><td>{r.evidence_records?.length||0}</td><td>{r.campaign?.name||'None established'}</td><td><a className="secondary-btn compact" href={`${api.defaults.baseURL}/api/reports/${r.id}.pdf`} onClick={event => {event.preventDefault();requestReportDownload(r.id)}}><Download size={15}/> PDF</a></td></tr>)}</tbody></table></div></section></>
}

export function ReviewPage(){
  const [rows,setRows]=useState([]); const [status,setStatus]=useState('pending')
  const load=()=>api.get('/api/analyses',{params:{status}}).then(r=>setRows(r.data)).catch(()=>setRows([]))
  useEffect(()=>{load()},[status])
  const review=async(r,label)=>{
    const notes=prompt('Analyst notes for this verified label:','') 
    if(notes===null)return
    const evidence=(r.evidence_records||[]).map(item=>`${item.id}: ${item.evidence}`).join('\n').slice(0,4000)
    const next=label==='inconclusive'?'escalated':'approved'
    try { await api.patch(`/api/analyses/${r.id}/review`,{
      status:next,verified_label:label,notes,evidence
    });load() } catch(err) { window.alert(err.response?.data?.detail||'Review could not be saved.') }
  }
  return <><PageHead eyebrow="Human oversight" title="Analyst Review Workspace" subtitle="Verified analyst labels are audited separately and never used for automatic training."/><div className="segmented review-tabs">{['pending','approved','rejected','escalated'].map(s=><button key={s} className={status===s?'active':''} onClick={()=>setStatus(s)}>{s}</button>)}</div><section className="panel"><div className="table-wrap"><table><thead><tr><th>ID</th><th>Submitted content</th><th>Verdict</th><th>Analyst labels</th></tr></thead><tbody>{rows.map(r=><tr key={r.id}><td>SCX-{String(r.id).padStart(6,'0')}</td><td className="mono">{r.submitted_content.slice(0,70)}</td><td><StatusBadge value={r.result_category}/></td><td><div className="row-actions"><button onClick={()=>review(r,'confirmed_malicious')}><ShieldAlert size={15}/> Confirm malicious</button><button onClick={()=>review(r,'confirmed_legitimate')}><CheckCircle2 size={15}/> Confirm legitimate</button><button onClick={()=>review(r,'inconclusive')}><AlertTriangle size={15}/> Inconclusive</button></div>{r.reviews?.[0]?.verified_label&&<small>Latest: {r.reviews[0].verified_label} · analyst #{r.reviews[0].reviewer_id} · {new Date(r.reviews[0].created_at).toLocaleString()}</small>}{r.reviews?.[0]?.evidence&&<small className="review-evidence">{r.reviews[0].evidence.slice(0,300)}</small>}</td></tr>)}</tbody></table></div></section></>
}

export function SettingsPage(){
  const [settings,setSettings]=useState(null)
  useEffect(()=>{api.get('/api/settings').then(r=>setSettings(r.data)).catch(()=>setSettings(null))},[])
  const [inviteToken,setInviteToken]=useState('')
  const [inviteMessage,setInviteMessage]=useState('')
  const acceptInvite=async e=>{
    e.preventDefault();setInviteMessage('')
    try {const {data}=await api.post('/api/organization/invitations/accept',{token:inviteToken});setInviteMessage(`Joined organization ${data.organization_id} as ${data.role}. Sign in again to refresh your workspace.`)}
    catch(err){setInviteMessage(err.response?.data?.detail||'Invitation could not be accepted.')}
  }
  return <><PageHead eyebrow="Platform" title="Settings" subtitle="Runtime model, safe inspection status and organization access."/><div className="settings-grid"><section className="panel setting-card"><div className="setting-icon"><FileText size={20}/></div><h3>Message ML baseline</h3><StatusBadge value={settings?.ml_configured?'Configured':'Not configured'}/><p>{settings?.ml_error||'The baseline uses its bundled seed dataset. Verified analyst labels are not used for automatic retraining.'}</p></section><section className="panel setting-card"><div className="setting-icon"><UserRound size={20}/></div><h3>Analyst profile</h3><p><strong>{settings?.user?.name||'Analyst'}</strong><br/>{settings?.user?.email||''}</p><span>{settings?.user?.role||'analyst'}</span></section><section className="panel setting-card"><div className="setting-icon"><ShieldAlert size={20}/></div><h3>Live URL inspection</h3><StatusBadge value="Disabled"/><p>{settings?.url_inspection?.reason||'Suspicious URLs are never opened.'}</p></section><section className="panel setting-card"><div className="setting-icon"><Users size={20}/></div><h3>Join an organization</h3><form onSubmit={acceptInvite}><label>One-time invitation code<input required value={inviteToken} onChange={e=>setInviteToken(e.target.value)} placeholder="Paste code from your organization admin"/></label><button className="secondary-btn">Accept invitation</button></form>{inviteMessage&&<p role="status">{inviteMessage}</p>}</section></div></>
}

export function OrganizationPage(){
  const [summary,setSummary]=useState(null)
  const [audit,setAudit]=useState([])
  const [email,setEmail]=useState('')
  const [invite,setInvite]=useState(null)
  const [error,setError]=useState('')
  useEffect(()=>{
    api.get('/api/organization/summary').then(r=>setSummary(r.data)).catch(e=>setError(e.response?.data?.detail||'Organization data could not be loaded.'))
    api.get('/api/organization/audit').then(r=>setAudit(r.data)).catch(()=>{})
  },[])
  const createInvite=async e=>{
    e.preventDefault();setError('');setInvite(null)
    try {const {data}=await api.post('/api/organization/invitations',{email});setInvite(data);setEmail('');api.get('/api/organization/audit').then(r=>setAudit(r.data))}
    catch(err){setError(err.response?.data?.detail||'Invitation could not be created.')}
  }
  return <>
    <PageHead eyebrow="Organization operations" title="Organization Threat Dashboard" subtitle="Shared incident and campaign totals are scoped to your organization."/>
    {error&&<div className="form-error">{error}</div>}
    <div className="metric-grid">{[['Organization',summary?.organization||'—'],['Analysts',summary?.analysts??0],['Incidents',summary?.incidents??0],['Campaigns',summary?.campaigns??0]].map(([label,value])=><div className="metric-card" key={label}><div className="metric-icon"><Building2 size={20}/></div><div><span>{label}</span><strong>{value}</strong></div></div>)}</div>
    <div className="dashboard-grid">
      <section className="panel setting-card"><div className="setting-icon"><Users size={20}/></div><h3>Invite an analyst</h3><p>Invitations expire after 24 hours and can only be accepted by the matching account email. The one-time code is shown once; share it through a trusted channel.</p><form onSubmit={createInvite}><label>Analyst email<input required type="email" value={email} onChange={e=>setEmail(e.target.value)}/></label><button className="primary-btn">Create invitation</button></form>{invite&&<div className="invite-code"><strong>One-time invitation code</strong><code>{invite.token}</code><small>Expires {new Date(invite.expires_at).toLocaleString()}</small></div>}</section>
      <section className="panel"><div className="panel-head"><div><span>Organization audit log</span><small>Recent access and configuration events</small></div></div><div className="table-wrap"><table><thead><tr><th>Actor</th><th>Action</th><th>Resource</th><th>Time</th></tr></thead><tbody>{audit.map((entry,i)=><tr key={`${entry.action}-${i}`}><td>{entry.actor_id}</td><td>{entry.action}</td><td>{entry.resource_type} {entry.resource_id||''}</td><td>{new Date(entry.created_at).toLocaleString()}</td></tr>)}{!audit.length&&<tr><td className="empty" colSpan="4">No audited events yet.</td></tr>}</tbody></table></div></section>
    </div>
  </>
}

export function ResearchEvaluationPage(){
  const [payload,setPayload]=useState('')
  const [modelVersion,setModelVersion]=useState('')
  const [result,setResult]=useState(null)
  const [history,setHistory]=useState([])
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const load=()=>api.get('/api/research/evaluations').then(r=>setHistory(r.data)).catch(e=>setError(e.response?.data?.detail||'Evaluation history could not be loaded.'))
  useEffect(()=>{load()},[])
  const submit=async e=>{
    e.preventDefault();setBusy(true);setError('');setResult(null)
    try {const body=JSON.parse(payload);const {data}=await api.post('/api/research/evaluations',{...body,model_version:modelVersion});setResult(data);load()}
    catch(err){setError(err.response?.data?.detail||err.message||'Evaluation could not be completed.')}
    finally{setBusy(false)}
  }
  return <>
    <PageHead eyebrow="Research module" title="Model Evaluation" subtitle="Metrics are computed only from supplied, labeled predictions. No evaluation result is fabricated."/>
    <div className="analysis-layout">
      <form className="panel analyzer" onSubmit={submit}><div className="panel-head"><div><span>Time-separated evaluation dataset</span><small>Domain-aware split · deduplicated sample fingerprints</small></div></div><label className="evaluation-version">Model/version identifier<input required maxLength="80" value={modelVersion} onChange={e=>setModelVersion(e.target.value)} placeholder="e.g. tfidf-logreg-2026-11"/></label><p className="evaluation-help">Provide at least 10 rows as JSON with positive_label and examples. Each example needs a unique SHA-256 sample_id, domain, dataset, split, timestamp, language_group, actual, predicted and positive_probability. Include train and later test rows; domains must not cross splits.</p><textarea required value={payload} onChange={e=>setPayload(e.target.value)} placeholder='{"positive_label":"smish","examples":[...]}'/>{error&&<div className="form-error">{error}</div>}<button className="primary-btn" disabled={busy}>{busy?<LoaderCircle className="spin" size={16}/>:<ClipboardCheck size={16}/>} Calculate and save metrics</button></form>
      <section className="panel result-panel"><div className="panel-head"><div><span>Evaluation results</span><small>Accuracy · precision · recall · macro-F1 · PR-AUC · calibration · drift</small></div></div>{result?<pre className="metric-output">{JSON.stringify(result,null,2)}</pre>:<div className="empty-state"><ClipboardCheck size={36}/><h3>No new evaluation</h3><p>Submit validated, time-separated test evidence to calculate metrics.</p></div>}</section>
    </div>
    <section className="panel evaluation-history"><div className="panel-head"><div><span>Saved evaluation history</span><small>Organization-scoped research results</small></div></div><div className="table-wrap"><table><thead><tr><th>Date</th><th>Model</th><th>Datasets</th><th>Samples</th><th>Accuracy</th><th>Macro-F1</th><th>PR-AUC</th></tr></thead><tbody>{history.map(row=><tr key={row.id}><td>{new Date(row.created_at).toLocaleString()}</td><td>{row.model_version}</td><td>{row.datasets.join(', ')}</td><td>{row.metrics.test.sample_count}</td><td>{row.metrics.test.accuracy.toFixed(3)}</td><td>{row.metrics.test.macro_f1.toFixed(3)}</td><td>{row.metrics.test.pr_auc==null?'Not available':row.metrics.test.pr_auc.toFixed(3)}</td></tr>)}{!history.length&&<tr><td className="empty" colSpan="7">No evaluations have been recorded.</td></tr>}</tbody></table></div></section>
  </>
}

export function GenericPage(){
  return <><PageHead eyebrow="SCAMNEX" title="Workspace" subtitle="This module is available through the navigation and can be expanded for specialized workflows."/></>
}
