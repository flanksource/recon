import { useEffect, useRef, useState } from 'react';
import { withBase } from '@rspress/core/runtime';

// facet renders a diagram at a fixed canvas width with its arrows baked in, so
// the page scales the whole iframe to the column rather than reflowing it.
export function DiagramFrame({ src, width, title }: { src: string; width: number; title: string }) {
  const wrapperRef = useRef<HTMLDivElement>(null);
  const frameRef = useRef<HTMLIFrameElement>(null);
  const [scale, setScale] = useState(1);
  const [height, setHeight] = useState(0);

  useEffect(() => {
    const wrapper = wrapperRef.current;
    if (!wrapper) return;
    const observer = new ResizeObserver(([entry]) => setScale(Math.min(1, entry!.contentRect.width / width)));
    observer.observe(wrapper);
    return () => observer.disconnect();
  }, [width]);

  const measure = () => {
    const document = frameRef.current?.contentDocument;
    const root = document?.getElementById('facet-root');
    if (!document?.body || !root) throw new Error(`diagram ${src} has no #facet-root; re-render it with facet html`);
    document.body.style.margin = '0';
    setHeight(Math.ceil(root.getBoundingClientRect().height));
  };

  // A statically rendered page can finish loading the iframe before React
  // hydrates and attaches onLoad, so measure now if it is already complete.
  useEffect(() => {
    if (frameRef.current?.contentDocument?.readyState === 'complete' && frameRef.current.contentDocument.body?.childElementCount) {
      measure();
    }
  }, []);

  return (
    <div ref={wrapperRef} className="w-full overflow-hidden rounded-2xl border border-night-edge" style={{ height: height * scale || undefined }}>
      <iframe
        ref={frameRef}
        src={withBase(src)}
        title={title}
        onLoad={measure}
        scrolling="no"
        className="block border-0"
        style={{ width, height: height || 600, transform: `scale(${scale})`, transformOrigin: '0 0' }}
      />
    </div>
  );
}
