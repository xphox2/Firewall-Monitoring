import { cn } from '@/lib/utils';
import { PANEL_EMPTY_HINTS } from '@/components/devices/device-ops-panels';
import {
  groupSensors,
  sensorInAlarm,
  type DeviceSensor,
} from '@/lib/device-detail';

/**
 * The environmental sensors of a device.
 *
 * V1 drew one card per sensor — name, unit, value, normal/alarm state, with
 * the alarm highlighted (cmd/api/static/js/admin-device-detail.js:1413-1460)
 * — and V2 showed only a COUNT of them.
 *
 * The cards are grouped by the kind of reading (temperature, fans, power,
 * voltage) so a rack of forty readings stays readable; the grouping is
 * derived from the sensor's own type, name and unit.
 */
export function SensorPanel({ sensors }: { sensors: DeviceSensor[] }) {
  const list = sensors ?? [];
  if (list.length === 0) {
    // V1 said what to turn on rather than leaving a gap.
    return (
      <div className="rounded-xl border border-border bg-bg-card p-4">
        <h2 className="text-sm font-semibold text-text">Environmental sensors</h2>
        <p className="py-3 text-center text-xs text-text-dim">{PANEL_EMPTY_HINTS.sensors}</p>
      </div>
    );
  }

  const groups = groupSensors(list);
  const alarms = list.filter(sensorInAlarm).length;

  return (
    <div className="rounded-xl border border-border bg-bg-card p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-text">Environmental sensors ({list.length})</h2>
          <p className="text-[11px] text-text-faint">
            {alarms > 0
              ? `${alarms} sensor(s) in alarm.`
              : 'No sensor is in alarm.'}
          </p>
        </div>
      </div>

      <div className="space-y-4">
        {groups.map((group) => (
          <div key={group.kind}>
            <h3 className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-text-faint">
              {group.label}
            </h3>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
              {group.sensors.map((sensor, idx) => (
                <SensorCard key={`${sensor.name}-${idx}`} sensor={sensor} />
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function SensorCard({ sensor }: { sensor: DeviceSensor }) {
  const alarm = sensorInAlarm(sensor);
  const value = Number(sensor.value);
  return (
    <div
      className={cn(
        'rounded-lg border bg-bg-panel p-3',
        alarm ? 'border-sig-crit/60' : 'border-border',
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="break-words text-xs font-semibold text-text" title={sensor.name}>
            {sensor.name || 'Unnamed sensor'}
          </div>
          <div className="text-[10px] uppercase tracking-wide text-text-faint">
            {sensor.unit || '—'}
          </div>
        </div>
        <span
          className={cn(
            'shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
            alarm
              ? 'bg-sig-crit/15 text-sig-crit-text'
              : sensor.status
                ? 'bg-sig-ok/15 text-sig-ok-text'
                : 'bg-bg-card text-text-faint',
          )}
        >
          {sensor.status || 'unknown'}
        </span>
      </div>
      <div
        className={cn(
          'mt-1.5 font-mono text-lg font-bold',
          alarm ? 'text-sig-crit-text' : 'text-text',
        )}
      >
        {isFinite(value) ? value.toFixed(1) : '—'}
      </div>
    </div>
  );
}
