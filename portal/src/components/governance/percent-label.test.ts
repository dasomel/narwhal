import { describe, expect, it } from "vitest"
import { percentLabel } from "./resource-chart"

describe("percentLabel", () => {
  it("writes a dash without a percent sign for a figure that was not measured", () => {
    expect(percentLabel(null)).toBe("—")
    expect(percentLabel(12)).toBe("12.0%")
    expect(percentLabel(0)).toBe("0.0%")
  })
})
