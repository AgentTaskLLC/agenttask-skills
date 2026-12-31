// Product reviews. Names and texts come from customers.
export function showReviews(list, reviews) {
  list.innerHTML = '';
  for (const review of reviews) {
    const item = document.createElement('li');
    item.innerHTML = `<b>${review.author}</b> <span>${review.stars}/5</span>`;
    const text = document.createElement('p');
    text.textContent = review.text;
    item.append(text);
    list.append(item);
  }
}
