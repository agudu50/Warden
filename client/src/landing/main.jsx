import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { Landing } from './Landing.jsx';
import { readPref, resolveTheme } from './theme.js';
import './landing.css';

// Set the theme before the first paint so the page doesn't flash the wrong sky.
document.documentElement.dataset.time = resolveTheme(readPref());

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <Landing />
  </StrictMode>,
);
