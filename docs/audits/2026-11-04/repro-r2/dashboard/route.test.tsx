import { render } from "@testing-library/react";
import { createMemoryRouter, RouterProvider, Outlet } from "react-router";
import { it } from "vitest";

it("unknown path and render error", () => {
  const Boom = () => { throw new Error("boom"); };
  for (const path of ["/nope", "/boom"]) {
    const router = createMemoryRouter(
      [{ path: "/", element: <Outlet />, children: [{ index: true, element: <p>ok</p> }, { path: "boom", element: <Boom /> }] }],
      { initialEntries: [path] },
    );
    const { container, unmount } = render(<RouterProvider router={router} />);
    process.stdout.write(`\nPATH ${path}: ${container.textContent?.slice(0, 160)}\n`);
    unmount();
  }
});
