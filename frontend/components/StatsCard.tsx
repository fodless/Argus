'use client';

import { motion } from 'framer-motion';
import { LucideIcon, TrendingUp, TrendingDown, Minus } from 'lucide-react';

interface StatsCardProps {
  title: string;
  value: number | string;
  icon: LucideIcon;
  trend?: 'up' | 'down' | 'neutral';
  trendValue?: string;
  iconColor?: string;
  valueColor?: string;
  delay?: number;
}

export default function StatsCard({
  title,
  value,
  icon: Icon,
  trend = 'neutral',
  trendValue,
  iconColor = 'text-blue-500',
  valueColor = 'text-white',
  delay = 0,
}: StatsCardProps) {
  const trendIcons = {
    up: TrendingUp,
    down: TrendingDown,
    neutral: Minus,
  };

  const trendColors = {
    up: 'text-green-500',
    down: 'text-red-500',
    neutral: 'text-gray-500',
  };

  const TrendIcon = trendIcons[trend];

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay, duration: 0.3 }}
      whileHover={{ scale: 1.02 }}
      className="relative group"
    >
      <div className="bg-white/5 border border-white/10 rounded-xl p-6 backdrop-blur-sm hover:bg-white/[0.07] transition-all">
        {/* Background glow */}
        <div className="absolute inset-0 bg-gradient-to-br from-blue-500/5 to-transparent rounded-xl opacity-0 group-hover:opacity-100 transition-opacity" />

        <div className="relative">
          {/* Header */}
          <div className="flex items-center justify-between mb-4">
            <span className="text-sm text-gray-500 font-medium">{title}</span>
            <Icon className={`w-5 h-5 ${iconColor}`} />
          </div>

          {/* Value */}
          <div className={`text-3xl font-bold ${valueColor} mb-2`}>
            {value}
          </div>

          {/* Trend */}
          {trendValue && (
            <div className="flex items-center space-x-1 text-xs">
              <TrendIcon className={`w-3 h-3 ${trendColors[trend]}`} />
              <span className="text-gray-500">{trendValue}</span>
            </div>
          )}
        </div>
      </div>
    </motion.div>
  );
}
