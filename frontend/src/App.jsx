import React, { useEffect, useState } from 'react';
import NewReview from './pages/NewReview.jsx';
import ReviewList from './pages/ReviewList.jsx';
import ResultsView from './pages/ResultsView.jsx';
import RunView from './pages/RunView.jsx';

function useHashRoute() {
  const [hash, setHash] = useState(window.location.hash || '#/');
  useEffect(() => {
    const onChange = () => setHash(window.location.hash || '#/');
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);
  return hash.slice(1);
}

export default function App() {
  const route = useHashRoute();
  const resultsMatch = route.match(/^\/reviews\/([\w-]+)\/results/);
  const runMatch = route.match(/^\/reviews\/([\w-]+)/);
  let page = <ReviewList />;
  if (route === '/new') page = <NewReview />;
  else if (resultsMatch) page = <ResultsView key={resultsMatch[1]} id={resultsMatch[1]} />;
  else if (runMatch) page = <RunView key={runMatch[1]} id={runMatch[1]} />;

  return (
    <div className="app">
      <header className="topbar">
        <a href="#/" className="brand"><span className="shield">◈</span> Security Review Assistant</a>
        <nav>
          <a href="#/">Reviews</a>
          <a href="#/new" className="btn btn-primary">New review</a>
        </nav>
      </header>
      <main>{page}</main>
    </div>
  );
}
