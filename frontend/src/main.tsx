import {createApi} from './api';
import {loadLiveData} from './live';
import {createRoot} from 'react-dom/client';
import {useEffect,useRef,useState} from 'react';
import type {Alert,DashboardData,DashboardProvider} from './model';
import {attackNames,severityNames,statusNames} from './model';
import {demoProvider} from './demo';
import {demoAlerts,demoEvents} from './demoLists';
import type {LogEvent} from './demoLists';
import './style.css';
type Page = 'dashboard' | 'events' | 'alerts';

function Header({page,onChange,live=false}:{page:Page;onChange:(page:Page)=>void;live?:boolean}){return <header><div className="head shell"><div className='logo'><svg width='26' height='26' viewBox='0 0 24 24' fill='none' stroke='currentColor' strokeWidth='1.8' strokeLinecap='round' strokeLinejoin='round'><path d='M12 2 L21 6 V12 C21 17 16 21 12 23 C8 21 3 17 3 12 V6 Z'/><path d='M7 12 L10 15 L17 8'/></svg></div><div><strong>Nano-SIEM</strong><small>МОНИТОРИНГ БЕЗОПАСНОСТИ</small></div><div className="spacer"/><span className="system">{live?'Рабочий режим':'Демонстрационный режим'}</span><span className="profile">NS</span></div><div className="nav"><nav className="shell">{([['dashboard','Панель мониторинга'],['events','События'],['alerts','Предупреждения']] as const).map(([key,label])=><button key={key} className={page===key?'active':''} aria-current={page===key?'page':undefined} onClick={()=>onChange(key)}>{label}</button>)}<div className="spacer"/><small>{live?'API':'ДЕМО-РЕЖИМ'}</small></nav></div></header>}
function LineChart({data,live=false}: {data:DashboardData;live?:boolean}){const max=Math.max(30,Math.ceil(Math.max(0,...data.timeline.map(p=>p.count))/10)*10);const points=data.timeline.map((p,i)=>({x:60+i*720/Math.max(1,data.timeline.length-1),y:126-110*p.count/max,...p}));return <section className="panel chart"><h2>Динамика событий</h2><p className="sub">{data.totalEvents} события за 24 часа · {live?'выборка API':'демонстрационный ряд'}</p><svg viewBox="0 0 810 172" role="img" aria-label="Динамика количества событий">{[0,1,2,3].map(i=><g key={i}><line x1="60" x2="780" y1={16+i*110/3} y2={16+i*110/3} stroke="#283b57"/><text x="18" y={20+i*110/3}>{Math.round(max*(1-i/3))}</text></g>)}<polyline points={points.map(p=>`${p.x},${p.y}`).join(' ')} fill="none" stroke="#6aa9ff" strokeWidth="3"/>{points.map(p=><g key={p.label}><circle cx={p.x} cy={p.y} r="4" fill="#17253c" stroke="#6aa9ff" strokeWidth="2"><title>{p.label}: {p.count}</title></circle><text x={p.x} y="153" textAnchor="middle">{p.label}</text></g>)}</svg></section>}
function Distribution({data}:{data:DashboardData}){const colors=['#6aa9ff','#ff6676','#efd073'];const total=data.distribution.reduce((a,b)=>a+b.count,0);let start=0;const stops=data.distribution.map((d,i)=>{const end=start+(total?d.count/total*100:0);const s=`${colors[i%colors.length]} ${start}% ${end}%`;start=end;return s;});return <section className="panel chart"><h2>Распределение по типам атак</h2><p className="sub">Всего {total} срабатываний</p><div className="distribution"><div className="donut" role="img" aria-label={`Всего срабатываний: ${total}`} style={{background:total?`conic-gradient(${stops.join(',')})`:'#283b57'}}><strong>{total}</strong></div><div className="legend">{data.distribution.map((d,i)=><div key={d.type}><i style={{background:colors[i%colors.length]}}/><span>{attackNames[d.type]}</span><small>{d.count} · {total?(d.count/total*100).toLocaleString('ru-RU',{maximumFractionDigits:1}):0}%</small></div>)}</div></div></section>}
function AlertTable({data,onSelect,onAll}:{data:DashboardData;onSelect:(a:Alert)=>void;onAll:()=>void}){return <section className="panel alerts"><div className="section-head"><div><h2>Последние предупреждения</h2><p className="sub">События, требующие внимания</p></div><button className="secondary" onClick={onAll}>Все предупреждения →</button></div><div className="table-wrap"><table><thead><tr>{['ID','Тип атаки','IP источника','Уровень угрозы','Кол-во','Статус','Время'].map(t=><th key={t}>{t}</th>)}</tr></thead><tbody>{data.recent.map(a=><tr key={a.id}><td><button className="id" onClick={()=>onSelect(a)}>{a.id}</button></td><td>{attackNames[a.type]}</td><td>{a.ip}</td><td><span className={`tag ${a.severity}`}>{severityNames[a.severity]}</span></td><td>{a.count}</td><td><span className={`tag ${a.status}`}>{statusNames[a.status]}</span></td><td className="muted">{a.time}</td></tr>)}</tbody></table></div></section>}
function Details({alert,onClose,onAcknowledge}:{
        alert:Alert;
        onClose:()=>void;
        onAcknowledge?:(id:string)=>Promise<void>
    }){
        const [busy,setBusy] = useState(false);
        const [ackError,setAckError] = useState('');

        async function acknowledge() {
            if (!onAcknowledge || busy) return;

            setBusy(true);
            setAckError('');

            try {
                await onAcknowledge(alert.id);
            } catch {
                setAckError('Не удалось подтвердить предупреждение');
            } finally {
                setBusy(false);
            }
        }
    useEffect(()=>{const onKey=(e:KeyboardEvent)=>{if(e.key==='Escape')onClose()};window.addEventListener('keydown',onKey);return()=>window.removeEventListener('keydown',onKey)},[onClose]);return <div className="overlay" onClick={onClose}><section className="panel modal" role="dialog" aria-modal="true" aria-label={alert.id} onClick={e=>e.stopPropagation()}><div className="section-head"><div><p className="eyebrow">ПРЕДУПРЕЖДЕНИЕ</p><h2>{alert.id}</h2></div><button autoFocus onClick={onClose} aria-label="Закрыть">×</button></div><h3>{attackNames[alert.type]}</h3><dl>{[['Тип',alert.type],['IP источника',alert.ip],['Уровень угрозы',severityNames[alert.severity]],['Количество',String(alert.count)],['Статус',statusNames[alert.status]],['Время UTC',alert.time]].map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>
    {ackError && <p role="alert">{ackError}</p>}
    {onAcknowledge && alert.status === 'new' &&
        <button disabled={busy} onClick={acknowledge}>
            {busy ? 'Подтверждение...' : 'Подтвердить'}
        </button>}
    <button onClick={onClose}>Закрыть</button></section></div>}
function Lists({page,onAlert,rows}:{page:'events'|'alerts';onAlert:(a:Alert)=>void;rows?:{events:LogEvent[];alerts:(Alert & {source:string})[]}}) {
 const [query,setQuery]=useState('');
 const [source,setSource]=useState('');
 const [critical,setCritical]=useState(false);
 const [status,setStatus]=useState('');
 const [event,setEvent]=useState<LogEvent|null>(null);
 const isEvents=page==='events';
 const match=(row:{id:string;ip:string;source:string;severity:string},extra:string)=> (!source||row.source===source)&&(!critical||row.severity==='critical')&&`${row.id} ${row.ip} ${extra}`.toLowerCase().includes(query.trim().toLowerCase());
 const events=(rows?.events ?? demoEvents).filter(x=>match(x,x.action));
 const alerts=(rows?.alerts ?? demoAlerts).filter(x=>match(x,attackNames[x.type])&&(!status||x.status===status));
 useEffect(()=>{const close=(e:KeyboardEvent)=>{if(e.key==='Escape')setEvent(null)};window.addEventListener('keydown',close);return()=>window.removeEventListener('keydown',close)},[]);
 return <><p className="eyebrow">{isEvents?'02 / СОБЫТИЯ':'03 / ПРЕДУПРЕЖДЕНИЯ'}</p><div className="title-row"><h1>{isEvents?'События':'Предупреждения'}</h1><span className="period">{rows?"Последние записи API · UTC":"Последние 24 часа · UTC"}</span></div><p className="description">{isEvents?'Журнал событий Nginx и SSH':'Обнаруженные угрозы и их состояние'}</p><section className="panel filters"><input aria-label="Поиск" placeholder="Поиск по ID, IP или описанию" value={query} onChange={e=>setQuery(e.target.value)}/><select aria-label="Источник" value={source} onChange={e=>setSource(e.target.value)}><option value="">Все источники</option><option>Nginx</option><option>SSH</option></select>{(!isEvents||!rows)&&<label><input type="checkbox" checked={critical} onChange={e=>setCritical(e.target.checked)}/> Только критические</label>}{!isEvents&&<select aria-label="Статус" value={status} onChange={e=>setStatus(e.target.value)}><option value="">Все статусы</option><option value="new">Новые</option><option value="ack">Подтверждённые</option></select>}<span className="muted">Показано: {isEvents?events.length:alerts.length}</span></section><section className="panel table-wrap list-panel"><table><thead><tr>{(isEvents?['ID','Время','Источник','IP источника','Действие','Результат',...(!rows?['Уровень']:[])]:['ID','Тип атаки','IP источника','Уровень угрозы','Кол-во','Статус','Время']).map(x=><th key={x}>{x}</th>)}</tr></thead><tbody>{isEvents?events.map(x=><tr key={x.id}><td><button className="id" onClick={()=>setEvent(x)}>{x.id}</button></td><td>{x.time}</td><td>{x.source}</td><td>{x.ip}</td><td>{x.action}</td><td>{x.result}</td>{!rows&&<td><span className={`tag ${x.severity}`}>{x.severity==='normal'?'Нормальный':severityNames[x.severity]}</span></td>}</tr>):alerts.map(x=><tr key={x.id}><td><button className="id" onClick={()=>onAlert(x)}>{x.id}</button></td><td>{attackNames[x.type]}</td><td>{x.ip}</td><td><span className={`tag ${x.severity}`}>{severityNames[x.severity]}</span></td><td>{x.count}</td><td><span className={`tag ${x.status}`}>{statusNames[x.status]}</span></td><td>{x.time}</td></tr>)}{(isEvents?events.length:alerts.length)===0&&<tr><td colSpan={isEvents&&rows?6:7}>Ничего не найдено</td></tr>}</tbody></table></section>{event&&<div className="overlay" onClick={()=>setEvent(null)}><section className="panel modal" role="dialog" aria-modal="true" aria-label={event.id} onClick={e=>e.stopPropagation()}><div className="section-head"><h2>{event.id}</h2><button autoFocus aria-label="Закрыть" onClick={()=>setEvent(null)}>×</button></div><h3>{event.action}</h3><dl>{[['Источник',event.source],['IP источника',event.ip],['Время UTC',event.time],['Результат',event.result]].map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl><h3>Исходная строка лога</h3><pre>{event.raw}</pre><button onClick={()=>setEvent(null)}>Закрыть</button></section></div>}</>;
}
export function App({provider}:{provider:DashboardProvider}){const [page,setPage]=useState<Page>('dashboard');const [data,setData]=useState<DashboardData>();const [error,setError]=useState('');const [selected,setSelected]=useState<Alert|null>(null);useEffect(()=>{let active=true;provider.getDashboard().then(d=>{if(active)setData(d)}).catch(()=>{if(active)setError('Не удалось загрузить данные')});return()=>{active=false}},[provider]);return <><Header page={page} onChange={setPage}/><main className="shell">{page!=='dashboard'?<Lists key={page} page={page} onAlert={setSelected}/>:<><p className="eyebrow">01 / ПАНЕЛЬ МОНИТОРИНГА</p><div className="title-row"><h1>Обзор безопасности</h1><span className="period">Последние 24 часа · UTC</span></div><p className="description">События Nginx и SSH, обнаруженные атаки и общая статистика.</p>{error?<p role="alert">{error}</p>:!data?<p>Загрузка…</p>:<><div className="stats">{[{title:'Получено событий',value:data.totalEvents,foot:'За последние 24 часа',color:'blue'},{title:'Предупреждений',value:data.totalAlerts,foot:`${data.newAlerts} новых · ${data.acknowledged} подтверждены`,color:'orange'},{title:'Критических угроз',value:data.critical,foot:'Требуют внимания',color:'red'},{title:'Источники логов',value:data.sources.length,foot:data.sources.join(' · '),color:'green'}].map(s=><section key={s.title} className="panel stat"><p>{s.title}</p><strong>{s.value}</strong><small className={s.color}>{s.foot}</small></section>)}</div><div className="charts"><LineChart data={data}/><Distribution data={data}/></div><AlertTable data={data} onSelect={setSelected} onAll={()=>setPage('alerts')}/></>}</>}<footer><span>Nano-SIEM / ДЕМОНСТРАЦИОННЫЕ ДАННЫЕ</span><span>Время UTC</span></footer></main>{selected&&<Details alert={selected} onClose={()=>setSelected(null)}/>}</>}

function LiveApp({baseUrl}:{baseUrl:string}) {
    const refreshRef = useRef<() => void>(() => {});

    async function acknowledgeAlert(id:string) {
        await createApi(baseUrl).acknowledgeAlert(id);

        setSelected(current =>
            current?.id === id
                ? {...current,status:'ack'}
                : current
        );

        refreshRef.current();
    }

    const [page,setPage] = useState<Page>('dashboard');
    const [snapshot,setSnapshot] =
        useState<Awaited<ReturnType<typeof loadLiveData>>>();
    const [selected,setSelected] = useState<Alert|null>(null);
    const [error,setError] = useState('');

    useEffect(() => {
        let active = true;
        let loading = false;
        let queued = false;
        let socket: WebSocket | undefined;
        let reconnect: ReturnType<typeof setTimeout> | undefined;

        async function refresh() {
            if (!active) return;

            if (loading) {
                queued = true;
                return;
            }

            loading = true;

            try {
                const data = await loadLiveData(baseUrl);

                if (active) {
                    setSnapshot(data);
                    setError('');
                }
            } catch {
                if (active) {
                    setError('Не удалось подключиться к серверу API');
                }
            } finally {
                loading = false;

                if (active && queued) {
                    queued = false;
                    void refresh();
                }
            }
        }

        function connect() {
            if (!active) return;

            try {
                const connection =
                    createApi(baseUrl).connectAlerts(() => {
                        void refresh();
                    });

                socket = connection;

                connection.addEventListener('open', () => {
                    void refresh();
                });

                connection.addEventListener('error', () => {
                    connection.close();
                });

                connection.addEventListener('close', () => {
                    if (active) {
                        reconnect = setTimeout(connect, 5000);
                    }
                });
            } catch {
                if (active) {
                    reconnect = setTimeout(connect, 5000);
                }
            }
        }

        refreshRef.current = () => {void refresh()};
        void refresh();
        connect();

        const timer = setInterval(() => {
            void refresh();
        }, 15000);

        return () => {
            active = false;
            refreshRef.current = () => {};
            clearInterval(timer);
            clearTimeout(reconnect);
            socket?.close();
        };
    }, [baseUrl]);

    const data = snapshot?.dashboard;

    return <>
        <Header page={page} onChange={setPage} live />
        <main className="shell">
            {error ? <p role="alert">{error}</p> :
             !snapshot || !data ? <p>Загрузка данных...</p> :
             page !== 'dashboard' ?
                <Lists key={page} page={page}
                    onAlert={setSelected} rows={snapshot} /> :
                <>
                    <h1>Обзор безопасности</h1>
                    <p className="description">
                        Данные за 24 часа в пределах полученной
                        выборки API: события загружаются постранично, до 100 групп предупреждений.
                    </p>
                    <div className="stats">
                        {[
                            ['Получено событий', data.totalEvents],
                            ['Предупреждений', data.totalAlerts],
                            ['Критических угроз', data.critical],
                            ['Источники логов', data.sources.length]
                        ].map(([label,value]) =>
                            <section key={label} className="panel stat">
                                <p>{label}</p>
                                <strong>{value}</strong>
                            </section>
                        )}
                    </div>
                    <div className="charts">
                        <LineChart data={data} live />
                        <Distribution data={data} />
                    </div>
                    <AlertTable data={data}
                        onSelect={setSelected}
                        onAll={()=>setPage('alerts')} />
                </>
            }
            <footer>
                <span>Nano-SIEM / ДАННЫЕ API</span>
                <span>Время UTC</span>
            </footer>
        </main>
        {selected &&
            <Details key={selected.id} alert={selected}
                onAcknowledge={acknowledgeAlert}
                onClose={()=>setSelected(null)} />}
    </>;
}

const rootElement = document.getElementById('root');
const apiUrl = (import.meta as ImportMeta & {
    env?: Record<string, string | undefined>
}).env?.VITE_API_URL;

if (rootElement) {
    createRoot(rootElement).render(
        apiUrl ? <LiveApp baseUrl={apiUrl} /> :
        <App provider={demoProvider} />
    );
}
