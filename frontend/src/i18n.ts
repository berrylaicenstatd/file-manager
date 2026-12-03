import i18n from "i18next";
import { initReactI18next } from "react-i18next";
import en from "./locales/en.json";
import zhHK from "./locales/zh-HK.json";

const stored = localStorage.getItem("lang");
const initial = stored === "en" || stored === "zh-HK" ? stored : "zh-HK";

void i18n.use(initReactI18next).init({
  resources: {
    "zh-HK": { translation: zhHK },
    en: { translation: en },
  },
  lng: initial,
  fallbackLng: "zh-HK",
  interpolation: { escapeValue: false },
});

export function setLanguage(lang: "zh-HK" | "en") {
  localStorage.setItem("lang", lang);
  void i18n.changeLanguage(lang);
  document.documentElement.lang = lang;
}

document.documentElement.lang = initial;

export default i18n;
