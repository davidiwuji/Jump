import { createClient } from '@/utils/supabase/server'
import { cookies } from 'next/headers'

export default async function Page() {
  const cookieStore = await cookies()
  const supabase = createClient(cookieStore)

  // Example: Fetch global intelligence or system alerts
  const { data: alerts } = await supabase.from('alerts').select('*').order('timestamp', { ascending: false }).limit(20)

  return (
    <div className="p-8 bg-[#0a0b10] min-h-screen text-white">
      <h1 className="text-3xl font-bold mb-6">Jump AI <span className="text-blue-500">Cloud Intelligence</span></h1>
      
      <div className="grid gap-4">
        {alerts?.map((alert) => (
          <div key={alert.id} className="p-4 bg-white/5 border border-white/10 rounded-xl">
            <div className="flex justify-between mb-2">
              <span className="text-xs font-bold text-slate-500">{new Date(alert.timestamp).toLocaleString()}</span>
              <span className={`text-xs px-2 py-0.5 rounded-full ${alert.score > 70 ? 'bg-red-500/20 text-red-500' : 'bg-amber-500/20 text-amber-500'}`}>
                Score: {alert.score}
              </span>
            </div>
            <h3 className="font-bold">{alert.title}</h3>
            <p className="text-sm text-slate-400">{alert.detail}</p>
          </div>
        ))}
        {(!alerts || alerts.length === 0) && (
          <p className="text-slate-500">No active threats detected in the cloud network.</p>
        )}
      </div>
    </div>
  )
}
