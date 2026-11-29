import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App.jsx';
import { readPref, resolveTheme } from './landing/theme.js';
import './styles.css';

// Same time-of-day look as the landing page; set before the first paint.
document.documentElement.dataset.time = resolveTheme(readPref());

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
