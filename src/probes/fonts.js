import { sha256Hex, sliceHash } from '../crypto.js';
import { isBrowser } from '../utils.js';

const FONT_BASELINES = ['monospace', 'sans-serif', 'serif'];
const FONT_TEST_STRING = 'mmmmmmmmmmlliWW01@#';
const FONT_WIDTH_EPSILON = 0.1;

export const FONT_CANDIDATES = [
  'Agency FB', 'Aharoni', 'Algerian', 'American Typewriter', 'Andale Mono',
  'Aparajita', 'Apple Chancery', 'Apple Color Emoji', 'Apple SD Gothic Neo', 'AppleGothic',
  'Arial', 'Arial Black', 'Arial Narrow', 'Arial Rounded MT Bold', 'Arial Unicode MS',
  'Avenir', 'Avenir Next', 'Bahnschrift', 'Baskerville', 'Batang',
  'Bauhaus 93', 'Bell MT', 'Berlin Sans FB', 'Bernard MT Condensed', 'Big Caslon',
  'Bodoni MT', 'Book Antiqua', 'Bookman Old Style', 'Bradley Hand', 'Britannic Bold',
  'Broadway', 'Brush Script MT', 'Calibri', 'Californian FB', 'Calisto MT',
  'Cambria', 'Cambria Math', 'Candara', 'Cascadia Code', 'Cascadia Mono',
  'Castellar', 'Centaur', 'Century', 'Century Gothic', 'Century Schoolbook',
  'Chalkboard', 'Chalkboard SE', 'Chalkduster', 'Chiller', 'Charter',
  'Cochin', 'Colonna MT', 'Comic Sans MS', 'Consolas', 'Constantia',
  'Cooper Black', 'Copperplate', 'Corbel', 'Courier', 'Courier New',
  'Curlz MT', 'DejaVu Sans', 'DejaVu Sans Mono', 'DejaVu Serif', 'Didot',
  'Droid Sans', 'Droid Sans Mono', 'Droid Serif', 'Ebrima', 'Edwardian Script ITC',
  'Elephant', 'Engravers MT', 'Eras Bold ITC', 'Euphemia', 'Felix Titling',
  'Fira Code', 'Fira Mono', 'Fira Sans', 'Footlight MT Light', 'Forte',
  'Franklin Gothic Medium', 'Freestyle Script', 'French Script MT', 'Futura', 'Gabriola',
  'Gadugi', 'Garamond', 'Geneva', 'Georgia', 'Gigi',
  'Gill Sans', 'Gill Sans MT', 'Goudy Old Style', 'Gulim', 'Haettenschweiler',
  'Harlow Solid Italic', 'Harrington', 'Helvetica', 'Helvetica Neue', 'Herculanum',
  'High Tower Text', 'Hoefler Text', 'Impact', 'Ink Free', 'Inter',
  'Javanese Text', 'JetBrains Mono', 'Jokerman', 'Juice ITC', 'Kristen ITC',
  'Kunstler Script', 'Lato', 'Leelawadee UI', 'Liberation Mono', 'Liberation Sans',
  'Liberation Serif', 'Lucida Bright', 'Lucida Calligraphy', 'Lucida Console', 'Lucida Fax',
  'Lucida Grande', 'Lucida Handwriting', 'Lucida Sans', 'Lucida Sans Unicode', 'MS Gothic',
  'MS Mincho', 'MS PGothic', 'MS Reference Sans Serif', 'MS Sans Serif', 'MS Serif',
  'MV Boli', 'Magneto', 'Malgun Gothic', 'Marker Felt', 'Marlett',
  'Matura MT Script Capitals', 'Meiryo', 'Menlo', 'Microsoft Himalaya', 'Microsoft JhengHei',
  'Microsoft New Tai Lue', 'Microsoft PhagsPa', 'Microsoft Sans Serif', 'Microsoft Tai Le', 'Microsoft YaHei',
  'Microsoft Yi Baiti', 'MingLiU', 'Mistral', 'Modern No. 20', 'Monaco',
  'Mongolian Baiti', 'Monotype Corsiva', 'Montserrat', 'Myanmar Text', 'Nirmala UI',
  'Noto Color Emoji', 'Noto Mono', 'Noto Sans', 'Noto Serif', 'Old English Text MT',
  'Onyx', 'Open Sans', 'Optima', 'Palatino', 'Palatino Linotype',
  'Papyrus', 'Parchment', 'Perpetua', 'PingFang SC', 'Playbill',
  'Poor Richard', 'Pristina', 'Raleway', 'Ravie', 'Roboto',
  'Roboto Mono', 'Rockwell', 'Segoe Print', 'Segoe Script', 'Segoe UI',
  'Segoe UI Emoji', 'Segoe UI Historic', 'Segoe UI Symbol', 'Showcard Gothic', 'SimHei',
  'SimSun', 'Sitka Text', 'Snap ITC', 'Source Code Pro', 'Source Sans Pro',
  'Stencil', 'Sylfaen', 'Symbol', 'Tahoma', 'Tempus Sans ITC',
  'Times', 'Times New Roman', 'Trebuchet MS', 'Ubuntu', 'Ubuntu Mono',
  'Verdana', 'Viner Hand ITC', 'Vivaldi', 'Vladimir Script', 'Webdings',
  'Wide Latin', 'Wingdings', 'Wingdings 2', 'Wingdings 3', 'Yu Gothic',
  'Zapfino',
];

export const EMPTY_FONTS = {
  supported: false,
  fonts: [],
  count: 0,
  hash: null,
};

/**
 * Zero-dependency canvas `measureText` probe for installed system/user fonts.
 * Safe in Node/SSR/headless environments (returns EMPTY_FONTS when Canvas2D is unavailable).
 */
export function probeFonts(candidates = FONT_CANDIDATES) {
  if (!isBrowser || typeof document === 'undefined') return { ...EMPTY_FONTS };

  try {
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    if (!ctx || typeof ctx.measureText !== 'function') return { ...EMPTY_FONTS };

    const baseWidths = {};
    for (const base of FONT_BASELINES) {
      ctx.font = `72px ${base}`;
      baseWidths[base] = ctx.measureText(FONT_TEST_STRING).width;
    }

    const detected = [];
    for (const font of candidates) {
      let found = false;
      for (const base of FONT_BASELINES) {
        ctx.font = `72px "${font}", ${base}`;
        const width = ctx.measureText(FONT_TEST_STRING).width;
        if (Math.abs(width - baseWidths[base]) > FONT_WIDTH_EPSILON) {
          found = true;
          break;
        }
      }
      if (found) detected.push(font);
    }

    detected.sort();
    return {
      supported: true,
      fonts: detected,
      count: detected.length,
      hash: detected.length > 0 ? sliceHash(sha256Hex(detected.join(',')), 'head8') : null,
    };
  } catch (err) {
    return { ...EMPTY_FONTS, error: err?.message || 'FONTS_ERR' };
  }
}
