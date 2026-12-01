// First-party module for the fixture shop's support page.
import { openingHours } from "./hours.mjs";

const el = document.getElementById("hours");
if (el) el.textContent = openingHours();
