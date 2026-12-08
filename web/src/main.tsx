import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { OobLanding } from "./Oob";
import "./styles.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    {window.location.pathname === "/oob" ? <OobLanding /> : <App />}
  </StrictMode>,
);
