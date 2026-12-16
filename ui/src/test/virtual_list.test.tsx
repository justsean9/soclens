import { describe, expect, it } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { VirtualList } from "../components/ui/VirtualList";

describe("VirtualList", () => {
  it("renders only a windowed subset of a large list and updates on scroll", () => {
    const items = Array.from({ length: 500 }, (_, i) => ({
      id: `item-${i}`,
      label: `Row ${i}`,
    }));

    render(
      <div style={{ height: 300 }}>
        <VirtualList
          items={items}
          estimateSize={40}
          overscan={2}
          getItemKey={(item) => item.id}
          ariaLabel="Large list"
          renderItem={(item) => (
            <div data-testid={`row-${item.id}`} style={{ height: 40 }}>
              {item.label}
            </div>
          )}
        />
      </div>,
    );

    const container = screen.getByLabelText("Large list");
    // Initial window should render top items, not all 500
    expect(screen.getByText("Row 0")).toBeInTheDocument();
    expect(screen.queryByText("Row 499")).not.toBeInTheDocument();

    const renderedInitial = container.querySelectorAll("[data-testid^='row-item-']");
    expect(renderedInitial.length).toBeGreaterThan(0);
    expect(renderedInitial.length).toBeLessThan(50);

    // Simulate scrolling down to ~row 250 (250 * 40 = 10000px)
    Object.defineProperty(container, "clientHeight", { value: 300, configurable: true });
    Object.defineProperty(container, "scrollTop", { value: 10000, configurable: true });
    fireEvent.scroll(container);

    expect(screen.getByText("Row 250")).toBeInTheDocument();
    expect(screen.queryByText("Row 0")).not.toBeInTheDocument();
  });

  it("renders emptyState when items array is empty", () => {
    render(
      <VirtualList
        items={[]}
        estimateSize={40}
        emptyState={<div>No items found</div>}
        renderItem={() => <div />}
      />,
    );
    expect(screen.getByText("No items found")).toBeInTheDocument();
  });
});
