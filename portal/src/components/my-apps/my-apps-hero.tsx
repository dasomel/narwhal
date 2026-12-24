"use client"

import { Narwhal } from "@/components/narwhal/narwhal"
import { HeroZoneFromData } from "@/components/dashboard/hero-zone"
import { useT } from "@/lib/i18n-client"
import type { MyAppsResponse } from "@/types/my-apps"
import type { HeroResponse } from "@/types/api"

interface MyAppsHeroProps {
  hero: MyAppsResponse["hero"]
  unavailable?: string[]
}

/** Adapts the MyAppsResponse hero payload into HeroResponse shape for HeroZoneFromData. */
export function MyAppsHero({ hero, unavailable }: MyAppsHeroProps) {
  const heroResponse: HeroResponse = {
    mode: hero.mode,
    mascot: hero.mascot,
    // My Apps has no cluster figures; zeros here were read by nobody (#1180).
    summary: null,
    unavailable,
    incidents: hero.incidents,
    incidentTotalCount: hero.incidents.length,
    copy: {
      title: hero.title,
      subtitle: hero.subtitle,
    },
    generatedAt: new Date().toISOString(),
  }

  return <HeroZoneFromData data={heroResponse} />
}

interface MyAppsHeroEmptyProps {
  t: (key: string) => string
}

export function MyAppsHeroEmpty() {
  const t = useT()
  return (
    <div
      className="relative overflow-hidden rounded-lg border px-5 py-5 flex items-center gap-4"
      style={{
        background: "var(--narwhal-hero-bg)",
        borderColor: "var(--narwhal-hero-border)",
      }}
    >
      <Narwhal state="loading" size={96} />
      <div>
        <div className="text-[17px] font-semibold text-foreground">{t("myApps.empty.title")}</div>
        <div className="text-[13px] text-muted-foreground mt-1">{t("myApps.empty.description")}</div>
      </div>
    </div>
  )
}
