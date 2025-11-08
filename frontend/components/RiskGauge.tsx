'use client';

interface RiskGaugeProps {
  score: number; // 0-100
}

export default function RiskGauge({ score }: RiskGaugeProps) {
  // Determine color based on score
  const getColor = () => {
    if (score >= 75) return { color: 'var(--critical)', text: 'CRITICAL' };
    if (score >= 50) return { color: 'var(--high)', text: 'HIGH' };
    if (score >= 25) return { color: 'var(--medium)', text: 'MEDIUM' };
    return { color: 'var(--accent)', text: 'LOW' };
  };

  const colorData = getColor();
  const percentage = Math.min(100, Math.max(0, score));

  return (
    <div className="flex flex-col items-center justify-center py-6">
      {/* Score Display */}
      <div className="text-center mb-4">
        <div className="text-6xl font-mono font-bold mb-2" style={{ color: colorData.color }}>
          {score}
        </div>
        <div className="text-xs uppercase tracking-wide font-medium" style={{ color: colorData.color }}>
          {colorData.text} RISK
        </div>
      </div>

      {/* Progress Bar */}
      <div className="w-full max-w-[280px]">
        <div className="h-2 rounded-full overflow-hidden" style={{ background: 'var(--bg-primary)' }}>
          <div
            className="h-full transition-all duration-500"
            style={{
              width: `${percentage}%`,
              background: colorData.color,
            }}
          />
        </div>
        <div className="flex justify-between mt-2 text-xs" style={{ color: 'var(--text-tertiary)' }}>
          <span>0</span>
          <span>50</span>
          <span>100</span>
        </div>
      </div>
    </div>
  );
}
