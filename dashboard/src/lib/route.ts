import { useEffect, useState } from "react";

// Hash routing only: #/findings or #/findings/<encoded finding id>.
// The build is served as static files from inside the binary, so no path routing.

export interface Route {
  page: string;
  param: string | null;
}

function parse(): Route {
  const raw = window.location.hash.replace(/^#\/?/, "");
  const [page, segment] = raw.split("/");
  let param: string | null = null;
  if (segment) {
    try {
      param = decodeURIComponent(segment);
    } catch {
      param = null;
    }
  }
  return { page: page || "overview", param };
}

export function link(page: string, param?: string): string {
  return `#/${page}${param ? `/${encodeURIComponent(param)}` : ""}`;
}

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(parse);
  useEffect(() => {
    const onChange = () => setRoute(parse());
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}
