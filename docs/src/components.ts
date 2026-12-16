/**
 * MDX globals registry — components available inside MDX without `import`.
 * Wired via `<Content components={components} />` in `[...slug].astro`.
 */

import { Aside } from "./components/ui/aside";
import { Badge } from "./components/ui/badge";
import Render from "./components/Render.astro";
import { Card } from "./components/ui/card";
import { CardGrid } from "./components/ui/card-grid";
import { LinkButton } from "./components/ui/link-button";
import { PackageManagers } from "./components/ui/package-managers";
import { Step, Steps } from "./components/ui/steps";
import { Tabs, TabItem } from "./components/ui/tabs";

export const components = {
  Aside,
  Badge,
  Card,
  CardGrid,
  LinkButton,
  PackageManagers,
  Render,
  Step,
  Steps,
  TabItem,
  Tabs,
};
