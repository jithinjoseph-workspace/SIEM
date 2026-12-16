import * as d3 from 'd3';

export function addGlowFilter(defs: any, id: string, color: string, blur = 4) {
  const f = defs.append('filter').attr('id', id)
    .attr('x', '-60%').attr('y', '-60%').attr('width', '220%').attr('height', '220%');
  f.append('feGaussianBlur').attr('in', 'SourceGraphic').attr('stdDeviation', blur).attr('result', 'blur');
  f.append('feFlood').attr('flood-color', color).attr('flood-opacity', 0.65).attr('result', 'color');
  f.append('feComposite').attr('in', 'color').attr('in2', 'blur').attr('operator', 'in').attr('result', 'glow');
  const merge = f.append('feMerge');
  merge.append('feMergeNode').attr('in', 'glow');
  merge.append('feMergeNode').attr('in', 'SourceGraphic');
}

export function getOrCreateTooltip(): any {
  let tt: any = d3.select('body').select('.cyber-d3-tooltip');
  if (tt.empty()) {
    tt = d3.select('body').append('div')
      .attr('class', 'cyber-d3-tooltip')
      .style('opacity', 0)
      .style('position', 'fixed')
      .style('pointer-events', 'none')
      .style('z-index', '9999999');
  }
  return tt;
}

export function positionTooltip(event: MouseEvent, tooltip: any, width = 280, height = 180) {
  const pad = 14;
  let x = event.clientX + pad;
  let y = event.clientY + pad;

  if (x + width > window.innerWidth - 12) {
    x = event.clientX - width - pad;
  }
  if (y + height > window.innerHeight - 12) {
    y = event.clientY - height - pad;
  }

  x = Math.max(10, x);
  y = Math.max(10, y);

  tooltip.style('left', `${x}px`).style('top', `${y}px`);
}
