// Test entry for the controls (`Gallery.test.tsx`): every control in every state, on each surface. It is for development
// only and never imported by the app; `nsh run GalleryHarness.tsx` shows it in a window or on a device.
import { mount } from "nsh";
import { Gallery } from "./src/ui/Gallery";

mount(() => <Gallery />);
