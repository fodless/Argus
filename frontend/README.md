# Argus Frontend - Vulnerability Scanner Dashboard

Modern, minimalistic Next.js dashboard for the Argus vulnerability scanner.

## Features

- **Real-time Scan Monitoring** - Watch scans progress live with automatic updates
- **Interactive Data Visualization** - Risk gauges, severity charts, and trend analysis
- **Smooth Animations** - Framer Motion powered transitions for fluid UX
- **Information Dense** - Minimalistic design that prioritizes data
- **Responsive Design** - Works seamlessly across all devices
- **Dark Mode** - Optimized for low-light environments

## Tech Stack

- **Next.js 14** - React framework with App Router
- **TypeScript** - Type-safe development
- **Tailwind CSS** - Utility-first styling
- **Framer Motion** - Smooth animations
- **Recharts** - Data visualization
- **Lucide React** - Icon library
- **date-fns** - Date formatting

## Quick Start

### Prerequisites

- Node.js 18+
- Backend API running (see `/backend`)

### Installation

```bash
cd frontend

# Install dependencies
npm install

# Create environment file
cp .env.local.example .env.local

# Update .env.local with your backend API URL
NEXT_PUBLIC_API_URL=http://localhost:8000/api

# Start development server
npm run dev
```

Visit http://localhost:3000

## Project Structure

```
frontend/
├── app/
│   ├── page.tsx              # Dashboard home
│   ├── scans/
│   │   ├── page.tsx          # Scans list
│   │   ├── new/page.tsx      # New scan form
│   │   └── [id]/page.tsx     # Scan details
│   ├── layout.tsx            # Root layout
│   └── globals.css           # Global styles
├── components/
│   ├── Navigation.tsx        # Top navigation bar
│   ├── StatsCard.tsx         # Statistics card
│   ├── RiskGauge.tsx         # Risk score gauge
│   └── SeverityChart.tsx     # Vulnerability chart
├── lib/
│   ├── api.ts                # API client
│   └── utils.ts              # Utility functions
└── public/                   # Static assets
```

## Design Philosophy

### Minimalistic & Information-Dense
- Clean, dark interface reduces visual noise
- Data takes center stage
- High contrast for readability
- Consistent spacing and typography

### Smooth Animations
- Framer Motion for fluid transitions
- Purposeful animations that enhance UX
- Page transitions, hover states, and micro-interactions
- Loading states with skeleton screens

### Performance First
- Server-side rendering where beneficial
- Optimized images and assets
- Code splitting and lazy loading
- Efficient re-renders

## API Integration

The frontend communicates with the FastAPI backend through a typed API client (`lib/api.ts`):

```typescript
import { api } from '@/lib/api';

// Create a scan
const result = await api.createScan({
  target_url: 'https://example.com',
  scan_type: 'full'
});

// Get scan details
const scan = await api.getScan(scanId);

// List scans
const scans = await api.getScans({ limit: 20 });
```

## Features Breakdown

### Dashboard Page
- Overall statistics (total scans, critical issues, avg risk score)
- Recent scans list with severity badges
- Risk score trends
- Vulnerability distribution charts

### New Scan Page
- URL input with validation
- Scan type selection (Quick, Full, Custom)
- Legal disclaimer
- Real-time feedback

### Scans List Page
- Searchable and filterable scan list
- Status indicators (queued, running, completed, failed)
- Quick delete functionality
- Pagination support

### Scan Details Page
- Real-time progress tracking
- Detailed vulnerability information
- Risk score gauge
- Expandable vulnerability cards
- Copy/export functionality
- Evidence and remediation guidance

## Customization

### Colors
Edit `tailwind.config.ts` for color scheme:
```typescript
colors: {
  primary: '#3b82f6',
  success: '#22c55e',
  warning: '#eab308',
  danger: '#ef4444',
}
```

### Animations
Modify animation timing in `tailwind.config.ts`:
```typescript
animation: {
  'fade-in': 'fadeIn 0.3s ease-in',
}
```

## Building for Production

```bash
# Build optimized production bundle
npm run build

# Start production server
npm start
```

## Deployment

### Vercel (Recommended)
```bash
vercel
```

### EC2 (AWS)
```bash
# Build application
npm run build

# Install PM2
npm install -g pm2

# Start with PM2
pm2 start npm --name "argus-frontend" -- start

# Setup Nginx reverse proxy
# Proxy port 3000 to port 80/443
```

### Docker
```dockerfile
FROM node:18-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production
COPY . .
RUN npm run build
EXPOSE 3000
CMD ["npm", "start"]
```

## Environment Variables

```env
NEXT_PUBLIC_API_URL         # Backend API endpoint
NEXT_PUBLIC_FIREBASE_*      # Firebase config (optional)
```

## Development Tips

- Use `console.log` sparingly - check Network tab for API calls
- Leverage React DevTools for component debugging
- Use TypeScript errors as guidance
- Test responsive design with DevTools device emulation
